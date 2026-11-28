package secretfetch

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"
)

// Quoter requests hardware TDX quotes from tdxs.
type Quoter interface {
	Issue(ctx context.Context, userData, nonce []byte) (string, error)
	Metadata(ctx context.Context) (json.RawMessage, error)
}

// SocketQuoter speaks tdxs's JSON-lines protocol over its Unix socket. It leaves the
// caller claim empty so tdxs tags the quote with the peer credential's username
// ("secret-fetch"), preventing any confusion with the attested endpoint's "endpoint" tag.
type SocketQuoter struct {
	Path    string
	Timeout time.Duration
}

const maxQuoteReply = 1 << 20

type tdxsReply struct {
	Data  json.RawMessage `json:"data"`
	Error *string         `json:"error"`
}

func (q SocketQuoter) call(ctx context.Context, method string, data any) (json.RawMessage, error) {
	path := q.Path
	if path == "" {
		path = DefaultQuoteSocket
	}
	timeout := q.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("evidence service %s: %w", path, err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	req, err := json.Marshal(map[string]any{"method": method, "data": data})
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(req, '\n')); err != nil {
		return nil, fmt.Errorf("evidence service %s: %w", path, err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, maxQuoteReply+1)).ReadBytes('\n')
	if len(line) > maxQuoteReply {
		return nil, fmt.Errorf("evidence service %s answered more than %d bytes", path, maxQuoteReply)
	}
	if err != nil && len(line) == 0 {
		return nil, fmt.Errorf("evidence service %s: %w", path, err)
	}
	var answer tdxsReply
	if err := json.Unmarshal(line, &answer); err != nil {
		return nil, fmt.Errorf("evidence service %s answered invalid JSON: %w", path, err)
	}
	if answer.Error != nil {
		return nil, fmt.Errorf("evidence service %s: %s", path, *answer.Error)
	}
	return answer.Data, nil
}

// Issue requests a quote from tdxs binding userData and nonce.
func (q SocketQuoter) Issue(ctx context.Context, userData, nonce []byte) (string, error) {
	data, err := q.call(ctx, "issue", map[string]string{
		"userData": hex.EncodeToString(userData),
		"nonce":    hex.EncodeToString(nonce),
	})
	if err != nil {
		return "", err
	}
	var issued struct {
		Document string `json:"document"`
	}
	if err := json.Unmarshal(data, &issued); err != nil || issued.Document == "" {
		return "", fmt.Errorf("evidence service %s returned no document", q.Path)
	}
	return issued.Document, nil
}

// Metadata returns the tdxs issuer's metadata JSON.
func (q SocketQuoter) Metadata(ctx context.Context) (json.RawMessage, error) {
	return q.call(ctx, "metadata", map[string]string{})
}
