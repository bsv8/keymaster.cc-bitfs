package arbitration

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	bitfsprotocol "github.com/bsv8/BitFSProtocol/protocol"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
)

type Endpoint struct {
	Name         string `json:"name,omitempty"`
	PublicKeyHex string `json:"publicKeyHex"`
	Address      string `json:"address"`
}

// Resolver 从报价中选择本地配置的可信仲裁公钥。
type Resolver interface {
	Select(context.Context, [][]byte) (bitfsprotocol.PublicKey, error)
}

type Client struct {
	Host      host.Host
	Endpoints []Endpoint
	Timeout   time.Duration
}

// PeerID derives the transport identity from the business public key.
func PeerID(publicKeyHex string) (peer.ID, error) {
	raw, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return "", fmt.Errorf("arbitration: public key hex: %w", err)
	}
	key, err := crypto.UnmarshalSecp256k1PublicKey(raw)
	if err != nil || len(raw) != 33 || (raw[0] != 2 && raw[0] != 3) || hex.EncodeToString(raw) != publicKeyHex {
		return "", errors.New("arbitration: lower-case compressed secp256k1 public key required")
	}
	return peer.IDFromPublicKey(key)
}

// AddressInfo rejects an endpoint whose /p2p identity differs from its key.
func (e Endpoint) AddressInfo() (*peer.AddrInfo, error) {
	expected, err := PeerID(e.PublicKeyHex)
	if err != nil {
		return nil, err
	}
	address, err := ma.NewMultiaddr(e.Address)
	if err != nil {
		return nil, fmt.Errorf("arbitration: invalid address: %w", err)
	}
	info, err := peer.AddrInfoFromP2pAddr(address)
	if err != nil {
		return nil, fmt.Errorf("arbitration: full /p2p address required: %w", err)
	}
	if info.ID != expected {
		return nil, errors.New("arbitration: address peer does not match public key")
	}
	return info, nil
}

func (c *Client) Select(ctx context.Context, offered [][]byte) (bitfsprotocol.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return bitfsprotocol.PublicKey{}, err
	}
	for _, endpoint := range c.Endpoints {
		for _, key := range offered {
			if hex.EncodeToString(key) != endpoint.PublicKeyHex {
				continue
			}
			if _, err := endpoint.AddressInfo(); err != nil {
				return bitfsprotocol.PublicKey{}, err
			}
			return bitfsprotocol.PublicKeyFromBytes(key)
		}
	}
	return bitfsprotocol.PublicKey{}, errors.New("arbitration: quote offers no locally trusted arbiter")
}

// Check 验证配置的 PeerID 并协商仲裁流，不发送业务请求。
func (c *Client) Check(ctx context.Context, endpoint Endpoint) error {
	if c.Host == nil {
		return errors.New("arbitration: host required")
	}
	remote, err := endpoint.AddressInfo()
	if err != nil {
		return err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := c.Host.Connect(ctx, *remote); err != nil {
		return err
	}
	for _, path := range []protocol.ID{"/bitfs/arbitration/submit/1.0.0", "/bitfs/arbitration/retrieve/1.0.0"} {
		stream, err := c.Host.NewStream(ctx, remote.ID, path)
		if err != nil {
			return err
		}
		_ = stream.Reset()
	}
	return nil
}
