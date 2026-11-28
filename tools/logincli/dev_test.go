//go:build dev

package main

const shellRow = "  shell                        a shell as operator\n"

func init() {
	operator.Commands = append(operator.Commands, Command{
		Name: "shell", Help: "a shell as operator",
		Run: func(v Values) []string { return Words("/usr/bin/bash") },
	})
}
