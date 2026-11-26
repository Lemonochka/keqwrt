package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

func fatal(v interface{}) {
	fmt.Fprintln(os.Stderr, v)
	os.Exit(1)
}

func main() {
	if len(os.Args) != 3 {
		fatal("usage: dnsprobe address domain")
	}

	query := make([]byte, 12)
	binary.BigEndian.PutUint16(query[0:2], 0x1234)
	binary.BigEndian.PutUint16(query[2:4], 0x0100)
	binary.BigEndian.PutUint16(query[4:6], 1)
	for _, label := range strings.Split(strings.TrimSuffix(os.Args[2], "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			fatal("invalid domain")
		}
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0, 0, 1, 0, 1)

	conn, err := net.DialTimeout("udp", os.Args[1], 3*time.Second)
	if err != nil {
		fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		fatal(err)
	}
	if _, err := conn.Write(query); err != nil {
		fatal(err)
	}

	response := make([]byte, 4096)
	n, err := conn.Read(response)
	if err != nil {
		fatal(err)
	}
	if n < 12 || binary.BigEndian.Uint16(response[0:2]) != 0x1234 {
		fatal("invalid DNS response")
	}
	flags := binary.BigEndian.Uint16(response[2:4])
	if flags&0x8000 == 0 || flags&0x000f != 0 {
		fatal(fmt.Sprintf("DNS error flags=%#x", flags))
	}
	answers := binary.BigEndian.Uint16(response[6:8])
	if answers == 0 {
		fatal("DNS returned no A records")
	}
	fmt.Println(answers)
}
