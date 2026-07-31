package privval

import (
	"errors"
	"fmt"
	"net"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	cmtnet "github.com/cometbft/cometbft/libs/net"
)

// IsConnTimeout returns a boolean indicating whether the error is known to
// report that a connection timeout occurred. This detects both fundamental
// network timeouts, as well as ErrConnTimeout errors.
func IsConnTimeout(err error) bool {
	_, ok := errors.Unwrap(err).(timeoutError)
	switch {
	case errors.As(err, &EndpointTimeoutError{}):
		return true
	case ok:
		return true
	default:
		return false
	}
}

// NewSignerListener creates a new SignerListenerEndpoint using the corresponding listen address
func NewSignerListener(listenAddr string, logger log.Logger) (*SignerListenerEndpoint, error) {
	return NewSignerListenerWithSecretConnKey(listenAddr, logger, ed25519.GenPrivKey())
}

// NewSignerListenerWithSecretConnKey creates a new SignerListenerEndpoint
// using the corresponding listen address and SecretConnection identity key.
func NewSignerListenerWithSecretConnKey(
	listenAddr string,
	logger log.Logger,
	secretConnKey crypto.PrivKey,
) (*SignerListenerEndpoint, error) {
	var listener net.Listener

	protocol, address := cmtnet.ProtocolAndAddress(listenAddr)
	ln, err := net.Listen(protocol, address)
	if err != nil {
		return nil, err
	}
	switch protocol {
	case "unix":
		listener = NewUnixListener(ln)
	case "tcp":
		tcpKey, ok := secretConnKey.(ed25519.PrivKey)
		if !ok {
			_ = ln.Close()
			return nil, fmt.Errorf("wrong private key type for tcp listener: expected ed25519.PrivKey, got %T", secretConnKey)
		}
		if len(tcpKey) == 0 {
			_ = ln.Close()
			return nil, errors.New("missing private key for tcp listener")
		}
		listener = NewTCPListener(ln, tcpKey)
	default:
		_ = ln.Close()
		return nil, fmt.Errorf(
			"wrong listen address: expected either 'tcp' or 'unix' protocols, got %s",
			protocol,
		)
	}

	pve := NewSignerListenerEndpoint(logger.With("module", "privval"), listener)

	return pve, nil
}

// GetFreeLocalhostAddrPort returns a free localhost:port address
func GetFreeLocalhostAddrPort() string {
	port, err := cmtnet.GetFreePort()
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("127.0.0.1:%d", port)
}
