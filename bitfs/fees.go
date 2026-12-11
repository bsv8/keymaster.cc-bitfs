package bitfs

import (
	"fmt"

	"github.com/bsv8/BitFSProtocol/pool"
	"github.com/bsv8/BitFSProtocol/protocol"
)

// PoolSettlementFee uses the canonical SDK opening-state constructor, as the
// browser does. The unsigned probe is never signed, persisted or broadcast.
func PoolSettlementFee(buyer, seller, arbiter protocol.PublicKey, rate protocol.SatoshisPerKilobyte) (uint64, error) {
	if rate < 1 {
		return 0, fmt.Errorf("bitfs: positive miner fee rate required")
	}
	engine, err := pool.NewMultisigPoolEngine(pool.MultisigPoolEngineConfig{
		BuyerPublicKey: buyer[:], SellerPublicKey: seller[:], ArbiterPublicKey: arbiter[:],
	})
	if err != nil {
		return 0, err
	}
	return engine.SettlementFee(uint64(rate))
}
