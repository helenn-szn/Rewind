// The guest service of Rewind. virtax puts it into a copy of a saved moment from outside, starts it there beside the
// machine's init, and passes calls on to it; nothing of it lies on the attacker's disk, and its files cannot be written
// from inside. It runs one of our small static tools and gives back what the tool wrote. It speaks gRPC, which is
// HTTP/2 with each message behind five bytes, and needs no more of it than two kinds of plain call.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const most = 1 << 20 // of a question, in bytes

var tools = map[string]string{"/rewind.Inside/Memory": "memory", "/rewind.Inside/Settle": "settle"}

type said struct {
	Code int    `json:"code"`
	Out  string `json:"out"`
	Err  string `json:"err"`
}

func run(at context.Context, bin, tool string, input []byte) (said, error) {
	at, end := context.WithTimeout(at, 2*time.Minute)
	defer end()
	var out, bad bytes.Buffer
	c := exec.CommandContext(at, filepath.Join(bin, tool), "in") // into the machine's own namespaces: see memory.c
	c.Env, c.Dir, c.Stdin, c.Stdout, c.Stderr = []string{}, "/", bytes.NewReader(input), &out, &bad
	err := c.Run()
	var ended *exec.ExitError
	if err != nil && !errors.As(err, &ended) {
		return said{}, err
	}
	return said{Code: c.ProcessState.ExitCode(), Out: out.String(), Err: bad.String()}, nil
}

func read(r io.Reader) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[1:])
	if head[0] != 0 || n > most {
		return nil, errors.New("the question is packed or too long")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func serve(bin string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/grpc")
		end := func(code, why string) {
			w.Header().Set(http.TrailerPrefix+"grpc-status", code)
			if why != "" {
				w.Header().Set(http.TrailerPrefix+"grpc-message", why)
			}
		}
		asked, err := read(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusOK)
			end("3", err.Error())
			return
		}
		var answer []byte
		switch tool, ok := tools[r.URL.Path]; {
		case r.URL.Path == "/virtax.init.Guest/Configure", r.URL.Path == "/virtax.init.Guest/Hook":
			answer = []byte{8, 1} // field 1, true: configured, or done
		case ok:
			s, err := run(r.Context(), bin, tool, asked)
			if err != nil {
				w.WriteHeader(http.StatusOK)
				end("13", err.Error())
				return
			}
			answer, _ = json.Marshal(s)
		default:
			w.WriteHeader(http.StatusOK)
			end("12", "there is no such call")
			return
		}
		head := make([]byte, 5, 5+len(answer))
		binary.BigEndian.PutUint32(head[1:], uint32(len(answer)))
		_, _ = w.Write(append(head, answer...))
		end("0", "")
	})
}

func main() {
	// init names the socket as the last argument.
	socket := os.Args[len(os.Args)-1]
	self, err := os.Executable()
	if err != nil || len(os.Args) < 2 {
		log.Fatal("no socket was named: ", err)
	}
	_ = os.Remove(socket)
	l, err := net.Listen("unix", socket)
	if err != nil {
		log.Fatal(err)
	}
	server := http.Server{Handler: serve(filepath.Dir(self)), Protocols: new(http.Protocols)}
	server.Protocols.SetUnencryptedHTTP2(true)
	log.Fatal(server.Serve(l))
}
