// Export the pinned SOCKS5 codec to the differential oracle without copying it.
package socks5

import (
	"bytes"
	"fmt"
)

func OracleRequest(data []byte) ([]byte, error) {
	r := bytes.NewReader(data)
	req, err := parseClientRequest(r)
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "%d\n%s\n%d\n%d", req.command, req.destination.addr, req.destination.port, len(data)-r.Len()), nil
}

func OracleReply(data []byte) ([]byte, error) {
	req, err := parseClientRequest(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.destination.addrType = getAddrType(req.destination.addr)
	return (&response{reply: replyCode(req.command), bindAddr: req.destination}).marshal()
}
