package logincli

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os/exec"
	"os/user"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxOpsRequestBytes = 8192
	maxOpsArgs         = 64
	maxFramePayload    = 65536
	defaultMaxPerUID   = 4
	opsReadTimeout     = 5 * time.Second
	opsWriteTimeout    = 10 * time.Second
	opsWaitDelay       = 2 * time.Second

	frameStdout byte = '1'
	frameStderr byte = '2'
	frameExit   byte = 'X'
)

// OpsServer executes declared root commands for peer-authenticated logins over a Unix socket
// using a bounded binary wire protocol (zero JSON on the untrusted wire).
//
// Wire protocol:
//
//	Request:  [uint16 argc][uint16 len][bytes]...  (argc >= 1; argv[0]=command, argv[1:]=args)
//	Response: repeated [1B tag][uint32 len][payload], ending with tag='X', len=1, [exitCode].
type OpsServer struct {
	Programs   map[string]*Program // login name -> compiled Program (root commands only)
	UIDs       map[uint32]*Program // optional pre-resolved UID -> Program (populated by ResolveUIDs)
	EventsPath string
	MaxPerUID  int
	Logger     *slog.Logger
	PeerUID    func(*net.UnixConn) (uint32, error)
	LookupUser func(uint32) (string, error)
	InForce    func() (string, error)

	activeMu sync.Mutex
	active   map[uint32]int
}

// ResolveUIDs maps every login in Programs to its numeric UID once at startup so
// request handling does not touch /etc/passwd per connection.
func (s *OpsServer) ResolveUIDs() error {
	resolved := make(map[uint32]*Program, len(s.Programs))
	for login, prog := range s.Programs {
		u, err := user.Lookup(login)
		if err != nil {
			return fmt.Errorf("looking up login %q: %w", login, err)
		}
		uid, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil {
			return fmt.Errorf("parsing uid %q for %q: %w", u.Uid, login, err)
		}
		resolved[uint32(uid)] = prog
	}
	s.UIDs = resolved
	return nil
}

// Serve accepts connections on listener until ctx is cancelled.
func (s *OpsServer) Serve(ctx context.Context, listener net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(ctx, conn)
	}
}

func (s *OpsServer) acquireSlot(uid uint32) bool {
	limit := s.MaxPerUID
	if limit <= 0 {
		limit = defaultMaxPerUID
	}
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if s.active == nil {
		s.active = make(map[uint32]int)
	}
	if s.active[uid] >= limit {
		return false
	}
	s.active[uid]++
	return true
}

func (s *OpsServer) releaseSlot(uid uint32) {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if s.active[uid] <= 1 {
		delete(s.active, uid)
		return
	}
	s.active[uid]--
}

func (s *OpsServer) authenticatePeer(uconn *net.UnixConn) (uint32, *Program, *Refusal) {
	peerFn := s.PeerUID
	if peerFn == nil {
		peerFn = unixPeerUID
	}
	uid, err := peerFn(uconn)
	if err != nil {
		return 0, nil, &Refusal{Code: 1, What: fmt.Sprintf("peer credentials unavailable: %v", err)}
	}
	if s.UIDs != nil {
		prog := s.UIDs[uid]
		if prog == nil {
			return uid, nil, &Refusal{Code: 1, What: fmt.Sprintf("uid %d has no root commands", uid)}
		}
		return uid, prog, nil
	}
	lookupFn := s.LookupUser
	if lookupFn == nil {
		lookupFn = defaultLookupUser
	}
	login, err := lookupFn(uid)
	if err != nil {
		return uid, nil, &Refusal{Code: 1, What: fmt.Sprintf("unknown caller uid %d", uid)}
	}
	prog := s.Programs[login]
	if prog == nil {
		return uid, nil, &Refusal{Code: 1, What: fmt.Sprintf("%s has no root commands", login)}
	}
	return uid, prog, nil
}

func readOpsRequest(uconn *net.UnixConn) (string, []string, *Refusal) {
	if err := uconn.SetReadDeadline(time.Now().Add(opsReadTimeout)); err != nil {
		return "", nil, &Refusal{Code: 2, What: fmt.Sprintf("setting read deadline: %v", err)}
	}
	defer func() { _ = uconn.SetReadDeadline(time.Time{}) }()

	var hdr [2]byte
	if _, err := io.ReadFull(uconn, hdr[:]); err != nil {
		return "", nil, &Refusal{Code: 2, What: fmt.Sprintf("reading request header: %v", err)}
	}
	argc := int(binary.BigEndian.Uint16(hdr[:]))
	if argc < 1 || argc > maxOpsArgs {
		return "", nil, &Refusal{Code: 2, What: fmt.Sprintf("invalid argument count %d", argc)}
	}
	remaining := maxOpsRequestBytes - 2
	words := make([]string, 0, argc)
	for i := 0; i < argc; i++ {
		if remaining < 2 {
			return "", nil, &Refusal{Code: 2, What: "request too large"}
		}
		if _, err := io.ReadFull(uconn, hdr[:]); err != nil {
			return "", nil, &Refusal{Code: 2, What: fmt.Sprintf("reading argument length: %v", err)}
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		remaining -= 2
		if n > remaining {
			return "", nil, &Refusal{Code: 2, What: "request too large"}
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(uconn, buf); err != nil {
			return "", nil, &Refusal{Code: 2, What: fmt.Sprintf("reading argument: %v", err)}
		}
		remaining -= n
		words = append(words, string(buf))
	}
	return words[0], words[1:], nil
}

func (s *OpsServer) authorizeCommand(prog *Program, command string, args []string) (Command, []string, *Refusal) {
	cmd, ok := prog.Find(command)
	if !ok || !cmd.Root {
		return Command{}, nil, &Refusal{
			Code: 2,
			What: fmt.Sprintf("%s runs no root command %q", prog.Login, command),
			Fix:  fmt.Sprintf("ssh %s@HOST with no command lists what it runs", prog.Login),
		}
	}
	inForce := s.InForce
	if inForce == nil {
		eventsPath := s.EventsPath
		if eventsPath == "" {
			eventsPath = DefaultEventsPath
		}
		inForce = func() (string, error) { return ModeIn(eventsPath) }
	}
	if refused := cmd.Offered(inForce); refused != nil {
		return Command{}, nil, refused
	}
	vals, what := cmd.Values(args)
	if what != "" {
		return Command{}, nil, &Refusal{
			Code: 2,
			What: what,
			Fix:  fmt.Sprintf("ssh %s@HOST %s", prog.Login, cmd.Usage()),
		}
	}
	argv := cmd.Expand(vals)
	if len(argv) == 0 {
		return Command{}, nil, &Refusal{Code: 2, What: fmt.Sprintf("%s produced empty argv", cmd.Name)}
	}
	return cmd, argv, nil
}

func writeFrame(conn net.Conn, mu *sync.Mutex, kind byte, payload []byte) error {
	mu.Lock()
	defer mu.Unlock()
	if err := conn.SetWriteDeadline(time.Now().Add(opsWriteTimeout)); err != nil {
		return err
	}
	var hdr [5]byte
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := conn.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func writeRefusal(conn net.Conn, mu *sync.Mutex, login string, r *Refusal) {
	prefix := login
	if prefix == "" {
		prefix = "ops-exec"
	}
	msg := fmt.Sprintf("%s: %s\n", prefix, r.What)
	if r.Fix != "" {
		msg += fmt.Sprintf("fix: %s\n", r.Fix)
	}
	_ = writeFrame(conn, mu, frameStderr, []byte(msg))
	code := byte(r.Code)
	if r.Code < 0 || r.Code > 255 {
		code = 1
	}
	_ = writeFrame(conn, mu, frameExit, []byte{code})
}

func (s *OpsServer) handle(parentCtx context.Context, raw net.Conn) {
	defer raw.Close()
	uconn, ok := raw.(*net.UnixConn)
	if !ok {
		return
	}
	var writeMu sync.Mutex

	uid, prog, refused := s.authenticatePeer(uconn)
	if refused != nil {
		writeRefusal(uconn, &writeMu, "", refused)
		return
	}
	if !s.acquireSlot(uid) {
		writeRefusal(uconn, &writeMu, prog.Login, &Refusal{
			Code: 1,
			What: "too many concurrent commands",
		})
		return
	}
	defer s.releaseSlot(uid)

	command, args, refused := readOpsRequest(uconn)
	if refused != nil {
		writeRefusal(uconn, &writeMu, prog.Login, refused)
		return
	}
	cmd, argv, refused := s.authorizeCommand(prog, command, args)
	if refused != nil {
		writeRefusal(uconn, &writeMu, prog.Login, refused)
		return
	}
	if s.Logger != nil {
		s.Logger.Info("executing root command", "login", prog.Login, "command", cmd.Name, "argv", argv)
	}

	cmdCtx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	// Cancel the process group if the peer disconnects while the command is running.
	go func() {
		buf := make([]byte, 1)
		for {
			if _, err := uconn.Read(buf); err != nil {
				cancel()
				return
			}
		}
	}()

	proc := exec.CommandContext(cmdCtx, argv[0], argv[1:]...)
	proc.Env = Environment("/root", "root", "")
	proc.Stdin = nil
	proc.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	proc.WaitDelay = opsWaitDelay
	proc.Cancel = func() error {
		if proc.Process == nil {
			return nil
		}
		err := unix.Kill(-proc.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
	proc.Stdout = &frameWriter{conn: uconn, mu: &writeMu, kind: frameStdout, cancel: cancel}
	proc.Stderr = &frameWriter{conn: uconn, mu: &writeMu, kind: frameStderr, cancel: cancel}

	exitCode := 0
	if err := proc.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
			if exitCode < 0 || exitCode > 255 {
				exitCode = 1
			}
		} else if cmdCtx.Err() != nil {
			return
		} else {
			writeRefusal(uconn, &writeMu, prog.Login, &Refusal{
				Code: 2,
				What: fmt.Sprintf("%s: %v", argv[0], err),
			})
			return
		}
	}
	_ = writeFrame(uconn, &writeMu, frameExit, []byte{byte(exitCode)})
}

type frameWriter struct {
	conn   net.Conn
	mu     *sync.Mutex
	kind   byte
	cancel context.CancelFunc
}

func (w *frameWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxFramePayload {
			chunk = p[:maxFramePayload]
		}
		if err := writeFrame(w.conn, w.mu, w.kind, chunk); err != nil {
			w.cancel()
			_ = w.conn.Close()
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func unixPeerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var ctlErr error
	if err := raw.Control(func(fd uintptr) {
		cred, ctlErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if ctlErr != nil {
		return 0, ctlErr
	}
	return cred.Uid, nil
}

func defaultLookupUser(uid uint32) (string, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", err
	}
	return u.Username, nil
}

func encodeOpsRequest(command string, args []string) ([]byte, error) {
	words := make([]string, 0, 1+len(args))
	words = append(words, command)
	words = append(words, args...)
	if len(words) > maxOpsArgs {
		return nil, fmt.Errorf("too many arguments (%d > %d)", len(words), maxOpsArgs)
	}
	total := 2
	for _, w := range words {
		if len(w) > 0xffff {
			return nil, fmt.Errorf("argument too long")
		}
		total += 2 + len(w)
	}
	if total > maxOpsRequestBytes {
		return nil, fmt.Errorf("request too large (%d > %d)", total, maxOpsRequestBytes)
	}
	buf := make([]byte, 0, total)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(words)))
	for _, w := range words {
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(w)))
		buf = append(buf, w...)
	}
	return buf, nil
}

// CallOps sends a binary command request to ops-exec over socketPath, streams stdout/stderr,
// and returns the remote exit code.
func CallOps(socketPath, command string, args []string, stdout, stderr io.Writer) int {
	req, err := encodeOpsRequest(command, args)
	if err != nil {
		fmt.Fprintf(stderr, "ops-exec: %v\n", err)
		return 2
	}
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "ops-exec: cannot connect to %s: %v\n", socketPath, err)
		return 2
	}
	defer conn.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(opsWriteTimeout))
	if _, err := conn.Write(req); err != nil {
		fmt.Fprintf(stderr, "ops-exec: send request: %v\n", err)
		return 2
	}
	_ = conn.SetWriteDeadline(time.Time{})

	var hdr [5]byte
	for {
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				fmt.Fprintf(stderr, "ops-exec: connection closed without exit status\n")
			} else {
				fmt.Fprintf(stderr, "ops-exec: reading response: %v\n", err)
			}
			return 2
		}
		kind := hdr[0]
		n := binary.BigEndian.Uint32(hdr[1:])
		if n > maxFramePayload {
			fmt.Fprintf(stderr, "ops-exec: frame too large (%d)\n", n)
			return 2
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(conn, payload); err != nil {
			fmt.Fprintf(stderr, "ops-exec: truncated frame: %v\n", err)
			return 2
		}
		switch kind {
		case frameStdout:
			if _, err := stdout.Write(payload); err != nil {
				return 1
			}
		case frameStderr:
			if _, err := stderr.Write(payload); err != nil {
				return 1
			}
		case frameExit:
			if len(payload) != 1 {
				fmt.Fprintf(stderr, "ops-exec: malformed exit frame\n")
				return 2
			}
			return int(payload[0])
		default:
			fmt.Fprintf(stderr, "ops-exec: unknown frame kind %q\n", kind)
			return 2
		}
	}
}
