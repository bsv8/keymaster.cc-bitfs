// Package seller implements the seller side of BitFS over the catalog: quotes,
// presign, funding verification, content delivery, payment completion and
// negotiated close.
//
// Everything is persist-before-send: exact Kind 1/2/3/4/5/6/7/12/13 bytes and
// the derived pool state are written before they are returned. Repeating a
// request for the same authorization reuses the saved exact answer instead of
// signing a new one.
package seller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	tx "github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv8/BitFSProtocol/content"
	bitfsdebug "github.com/bsv8/BitFSProtocol/debug"
	"github.com/bsv8/BitFSProtocol/pool"
	"github.com/bsv8/BitFSProtocol/protocol"
	protocolseller "github.com/bsv8/BitFSProtocol/seller"
	"github.com/bsv8/BitFSProtocol/wire"
	"github.com/bsv8/keymaster.cc-bitfs/arbitration"
)

const (
	defaultQuoteTTL       = 300 * time.Second
	defaultMaxBlocksBatch = 64
	defaultMediaType      = "application/octet-stream"
	sessionQuoteName      = "quote.bin"
	sessionKind2Name      = "kind2-opening-request.bin"
	sessionKind3Name      = "kind3-opening-response.bin"
	sessionKind4Name      = "kind4-funding-delivery.bin"
	sessionMetaName       = "meta.json"
	sessionOpeningName    = "opening.cbor"
	sessionLatestPayment  = "latest-payment.bin"
	sessionFundingRawName = "funding-transaction.bin"
	sessionKind12Name     = "kind12-close-request.bin"
	sessionKind13Name     = "kind13-close-response.bin"
	sessionCloseTxName    = "close-transaction.bin"
	deliveriesDir         = "deliveries"
	paymentsDir           = "payments"
)

var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)

// Seller serves one catalog root.
type Seller struct {
	Sessions SessionStore
	Signer   protocol.Signer
	Facts    func() protocol.Facts
	Catalog  Catalog
	Pricing  Pricing
	// RootID binds quotes/sessions to one shared root. Empty means legacy
	// single-root mode; multi-root daemons always set it.
	RootID string
	// Arbiters are the arbiter public keys this server offers in quotes.
	Arbiters []protocol.PublicKey
	// Arbitration 校验池指定的仲裁方在本地可信服务目录内。
	Arbitration arbitration.Resolver
	// SubmitClose submits the persisted, exact close transaction.
	SubmitClose func(context.Context, CloseSubmission) error
	// QuoteTTL is the quote validity; defaults to 300s.
	QuoteTTL time.Duration
	// MaxBlocksPerBatch is the quote batch limit; defaults to 64.
	MaxBlocksPerBatch uint64
}

type sessionMeta struct {
	// QuoteSessionID 固定引用原开池连接的 exact 报价；不限制此池的后续购买。
	QuoteSessionID string `json:"quoteSessionId,omitempty"`
	SessionID      string `json:"sessionId"`
	SellerID       string `json:"sellerId"`
	SeedHashHex    string `json:"seedHash"`
	FilePath       string `json:"filePath"`
	// RootID + RelativePath bind the session to the exact shared root file.
	// In-flight fulfillment must use this binding and never switch to a
	// same-named file in another root, even if the original root was deleted.
	RootID            string `json:"rootId,omitempty"`
	RelativePath      string `json:"relativePath,omitempty"`
	ExpiresAt         int64  `json:"expiresAt"`
	MaxBlocksPerBatch uint64 `json:"maxBlocksPerBatch"`
}

type deliveryRecord struct {
	AuthorizationID string `json:"authorizationId"`
	Kind5Path       string `json:"kind5"`
	Kind6Path       string `json:"kind6"`
}

// QuoteRequest is one buyer's demand for a quote.
type QuoteRequest struct {
	SessionID           string
	SellerID            string
	BuyerPublicKey      protocol.PublicKey
	SeedHashHex         string
	RecommendedFilename string
}

// QuoteResult is the persisted quote.
type QuoteResult struct {
	SessionID  string
	Kind1      []byte
	ExpiresAt  int64
	SeedPrice  uint64
	BlockPrice uint64
	FilePath   string
	FileSize   uint64
	BlockCount uint64
}

func (s *Seller) validate() error {
	if s.Sessions == nil || s.Signer == nil || s.Facts == nil || s.Catalog == nil || s.Pricing == nil {
		return errors.New("sell: sessions store, signer, facts, index and pricing are required")
	}
	return nil
}

func validSessionID(sessionID string) error {
	if len(sessionID) == 0 || len(sessionID) > 200 || !sessionIDPattern.MatchString(sessionID) {
		return fmt.Errorf("sell: invalid session id %q", sessionID)
	}
	for _, segment := range strings.Split(sessionID, "/") {
		if segment == "." || segment == ".." {
			return fmt.Errorf("sell: invalid session id %q", sessionID)
		}
	}
	return nil
}

func sessionPath(sessionID, name string) string {
	return "sessions/" + sessionID + "/" + name
}

// CreateQuote prices one file and signs exact Kind 1. The quote is persisted
// before it is returned.
func (s *Seller) CreateQuote(ctx context.Context, request QuoteRequest) (*QuoteResult, error) {
	bitfsdebug.Log("keymaster.cc-bitfs", "seller.quote.prepare", func() any { return request })
	if err := s.validate(); err != nil {
		return nil, err
	}
	if err := validSessionID(request.SessionID); err != nil {
		return nil, err
	}
	entry, err := s.Catalog.Preferred(ctx, request.SeedHashHex)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, fmt.Errorf("sell: no catalog file for seed %s", request.SeedHashHex)
	}
	if request.RecommendedFilename != "" {
		if sanitized := sanitizeName(request.RecommendedFilename); sanitized != "" {
			entry = &CatalogEntry{
				Path: entry.Path, RelativePath: entry.RelativePath, Name: sanitized,
				Size: entry.Size, SeedHashHex: entry.SeedHashHex, BlockCount: entry.BlockCount, Seed: entry.Seed,
			}
		}
	}
	seedPrice, blockPrice, _ := s.Pricing.Effective(entry.RelativePath)
	seedPriceValue, err := parseSats(seedPrice)
	if err != nil {
		return nil, err
	}
	blockPriceValue, err := parseSats(blockPrice)
	if err != nil {
		return nil, err
	}
	ttl := s.QuoteTTL
	if ttl <= 0 {
		ttl = defaultQuoteTTL
	}
	maxBlocks := s.MaxBlocksPerBatch
	if maxBlocks == 0 {
		maxBlocks = defaultMaxBlocksBatch
	}
	now := time.Now()
	expiresAt := now.Unix() + int64(ttl/time.Second)
	artifact, terms, err := protocolseller.CreateQuote(ctx, protocol.Facts{Now: now}, s.Signer, protocolseller.QuoteDraft{
		SeedHash:                   seedHashBytes(entry.SeedHashHex),
		BuyerPublicKey:             request.BuyerPublicKey,
		SeedPriceSatoshis:          protocol.Satoshis(seedPriceValue),
		FullBlockPriceSatoshis:     protocol.Satoshis(blockPriceValue),
		FileSizeBytes:              entry.Size,
		QuoteExpiresAtUnixSeconds:  content.UnixSeconds(expiresAt),
		SupportedArbiterPublicKeys: append([]protocol.PublicKey(nil), s.Arbiters...),
		RecommendedFilename:        entry.Name,
		MaxBlocksPerBatch:          maxBlocks,
		MediaType:                  mediaTypeFor(entry.Name),
	})
	if err != nil {
		return nil, fmt.Errorf("sell: create quote: %w", err)
	}
	kind1 := artifact.Bytes()
	if err := s.Sessions.SaveExact(sessionPath(request.SessionID, sessionQuoteName), kind1); err != nil {
		return nil, err
	}
	meta := sessionMeta{
		SessionID: request.SessionID, SellerID: request.SellerID, SeedHashHex: entry.SeedHashHex,
		FilePath: entry.Path, RootID: s.RootID, RelativePath: entry.RelativePath,
		ExpiresAt: expiresAt, MaxBlocksPerBatch: maxBlocks,
	}
	if err := s.saveMeta(meta); err != nil {
		return nil, err
	}
	termsCBOR, err := content.EncodeFileQuoteTerms(terms)
	if err != nil {
		return nil, err
	}
	termsID := sha256.Sum256(termsCBOR)
	// 条款ID是报价索引，传输会话不是池身份；各会话及逐次交付仍保留 exact 原文。
	if err := s.Sessions.Save("quotes/"+hex.EncodeToString(termsID[:])+".bin", kind1); err != nil {
		return nil, err
	}
	return &QuoteResult{
		SessionID: request.SessionID, Kind1: kind1, ExpiresAt: expiresAt,
		SeedPrice: seedPriceValue, BlockPrice: blockPriceValue,
		FilePath: entry.Path, FileSize: entry.Size, BlockCount: entry.BlockCount,
	}, nil
}

// Presign answers exact Kind 2 with exact Kind 3. Repeated calls for the same
// Kind 2 return the saved Kind 3.
func (s *Seller) Presign(ctx context.Context, sessionID string, kind2 []byte) ([]byte, error) {
	bitfsdebug.Log("keymaster.cc-bitfs", "seller.opening.presign", func() any { return map[string]any{"sessionId": sessionID, "bytes": len(kind2)} })
	if err := s.validate(); err != nil {
		return nil, err
	}
	if err := validSessionID(sessionID); err != nil {
		return nil, err
	}
	if _, err := s.loadMeta(sessionID); err != nil {
		return nil, err
	}
	if existing, err := s.Sessions.Load(sessionPath(sessionID, sessionKind3Name)); err == nil {
		if savedKind2, err := s.Sessions.Load(sessionPath(sessionID, sessionKind2Name)); err == nil && string(savedKind2) == string(kind2) {
			return existing, nil
		}
		return nil, errors.New("sell: session already presigned a different opening request")
	}
	artifact, _, err := protocolseller.PreparePresign(ctx, kind2, s.Signer)
	if err != nil {
		return nil, fmt.Errorf("sell: prepare presign: %w", err)
	}
	kind3 := artifact.Bytes()
	if err := s.Sessions.SaveExact(sessionPath(sessionID, sessionKind2Name), kind2); err != nil {
		return nil, err
	}
	if err := s.Sessions.SaveExact(sessionPath(sessionID, sessionKind3Name), kind3); err != nil {
		return nil, err
	}
	return kind3, nil
}

// VerifyFunding verifies exact Kind 4 and persists the opening and pool state.
func (s *Seller) VerifyFunding(ctx context.Context, sessionID string, kind4 []byte) error {
	bitfsdebug.Log("keymaster.cc-bitfs", "seller.funding.verify", func() any { return map[string]any{"sessionId": sessionID, "bytes": len(kind4)} })
	if err := s.validate(); err != nil {
		return err
	}
	if err := validSessionID(sessionID); err != nil {
		return err
	}
	opening, err := s.loadOpening(sessionID)
	if err != nil {
		return err
	}
	fundingRaw, poolEvidence, err := protocolseller.VerifyFunding(kind4, opening)
	if err != nil {
		return fmt.Errorf("sell: verify funding: %w", err)
	}
	if err := s.Sessions.SaveExact(sessionPath(sessionID, sessionKind4Name), kind4); err != nil {
		return err
	}
	if err := s.Sessions.SaveExact(sessionPath(sessionID, sessionFundingRawName), fundingRaw); err != nil {
		return err
	}
	encoded, err := pool.EncodeOpeningProof(poolEvidence.Opening)
	if err != nil {
		return fmt.Errorf("sell: encode opening proof: %w", err)
	}
	if err := s.Sessions.SaveExact(sessionPath(sessionID, sessionOpeningName), encoded); err != nil {
		return err
	}
	return nil
}

// PrepareDelivery verifies exact Kind 5, serves the content from the catalog
// and persists exact Kind 6. A repeated authorization returns the saved
// delivery byte for byte.
func (s *Seller) PrepareDelivery(ctx context.Context, sessionID string, kind5 []byte) ([]byte, error) {
	bitfsdebug.Log("keymaster.cc-bitfs", "seller.delivery.prepare", func() any { return map[string]any{"sessionId": sessionID, "bytes": len(kind5)} })
	if err := s.validate(); err != nil {
		return nil, err
	}
	if err := validSessionID(sessionID); err != nil {
		return nil, err
	}
	authorizationID, err := authorizationIDOf(kind5)
	if err != nil {
		return nil, fmt.Errorf("sell: invalid kind5: %w", err)
	}
	kind6Path := sessionPath(sessionID, deliveriesDir+"/"+authorizationID+"/kind6.bin")
	if existing, err := s.Sessions.Load(kind6Path); err == nil {
		return existing, nil
	}
	quoteRaw, err := s.quoteForRequest(sessionID, kind5)
	if err != nil {
		return nil, err
	}
	poolEvidence, err := s.loadPool(sessionID)
	if err != nil {
		return nil, err
	}
	signedQuote, err := content.DecodeSignedFileQuote(quoteRaw)
	if err != nil {
		return nil, err
	}
	terms, err := content.DecodeFileQuoteTerms(signedQuote.FileQuoteTermsCBOR)
	if err != nil {
		return nil, err
	}
	seedHashHex := hex.EncodeToString(terms.SeedHash)
	catalogEntry, err := s.Catalog.Preferred(ctx, seedHashHex)
	if err != nil {
		return nil, err
	}
	if catalogEntry == nil {
		return nil, fmt.Errorf("sell: catalog file for seed %s disappeared", seedHashHex)
	}
	// 验证授权和完整仲裁候选后才允许读取正文块，不能只检查内容款余额。
	// 金额分类所需的已验证 seed 先行读取（仅 seed、非正文块）。
	summary, err := protocolseller.InspectDeliveryRequest(s.Facts(), protocolseller.InspectDeliveryRequestInput{
		QuoteRaw: quoteRaw, Pool: poolEvidence, RequestRaw: kind5, Seed: catalogEntry.Seed,
	})
	if err != nil {
		return nil, fmt.Errorf("sell: reject delivery request: %w", err)
	}
	if s.Arbitration == nil {
		return nil, errors.New("sell: trusted arbiter directory is required")
	}
	if _, err := s.Arbitration.Select(ctx, [][]byte{poolEvidence.Opening.ArbiterPublicKey}); err != nil {
		return nil, fmt.Errorf("sell: select arbiter: %w", err)
	}
	details, err := pool.DeriveOpeningDetails(poolEvidence.Opening)
	if err != nil {
		return nil, err
	}
	if _, err := pool.BuildArbitrationPaymentFromClaim(details.PoolOutputSatoshis, details.PoolLockingScript, poolEvidence.Opening.RefundTemplateRaw, uint32(summary.PaymentSequence), uint64(summary.SellerAmountAfterSatoshis)); err != nil {
		return nil, fmt.Errorf("sell: insufficient complete delivery capacity: %w", err)
	}
	payloads, seed, err := s.servePayloads(ctx, sessionID, seedHashHex, kind5)
	if err != nil {
		return nil, err
	}
	artifact, _, err := protocolseller.PrepareDelivery(ctx, s.Facts(), protocolseller.DeliveryInput{
		QuoteRaw: quoteRaw, Pool: poolEvidence, RequestRaw: kind5,
		ContentPayloads: payloads, Seed: seed,
	}, s.Signer)
	if err != nil {
		return nil, fmt.Errorf("sell: prepare delivery: %w", err)
	}
	kind6 := artifact.Bytes()
	if err := s.Sessions.SaveExact(sessionPath(sessionID, deliveriesDir+"/"+authorizationID+"/quote.bin"), quoteRaw); err != nil {
		return nil, err
	}
	if err := s.Sessions.SaveExact(sessionPath(sessionID, deliveriesDir+"/"+authorizationID+"/kind5.bin"), kind5); err != nil {
		return nil, err
	}
	if err := s.Sessions.SaveExact(kind6Path, kind6); err != nil {
		return nil, err
	}
	record := deliveryRecord{AuthorizationID: authorizationID,
		Kind5Path: sessionPath(sessionID, deliveriesDir+"/"+authorizationID+"/kind5.bin"),
		Kind6Path: kind6Path}
	encoded, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	if err := s.Sessions.SaveExact(sessionPath(sessionID, deliveriesDir+"/"+authorizationID+"/record.json"), encoded); err != nil {
		return nil, err
	}
	return kind6, nil
}

// PreparePoolLessDelivery verifies an exact unified Kind 5 request without a
// payment authorization against the persisted quote, resolves the requested
// payloads from the bound catalog entry and persists the signed Kind 6 before
// returning it. Repeating the same request reuses the saved exact Kind 6
// instead of signing a new one. Zero-amount delivery involves no fee pool,
// arbiter or chain facts; the protocol independently verifies the batch
// amount is zero before any content is read for delivery.
func (s *Seller) PreparePoolLessDelivery(ctx context.Context, sessionID string, kind5 []byte) ([]byte, error) {
	bitfsdebug.Log("keymaster.cc-bitfs", "seller.poolLess.prepare", func() any { return map[string]any{"sessionId": sessionID, "bytes": len(kind5)} })
	if err := s.validate(); err != nil {
		return nil, err
	}
	if err := validSessionID(sessionID); err != nil {
		return nil, err
	}
	quoteRaw, err := s.loadQuote(sessionID)
	if err != nil {
		return nil, err
	}
	signedQuote, err := content.DecodeSignedFileQuote(quoteRaw)
	if err != nil {
		return nil, err
	}
	terms, err := content.DecodeFileQuoteTerms(signedQuote.FileQuoteTermsCBOR)
	if err != nil {
		return nil, err
	}
	seedHashHex := hex.EncodeToString(terms.SeedHash)
	entry, err := s.Catalog.Preferred(ctx, seedHashHex)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, fmt.Errorf("sell: catalog file for seed %s disappeared", seedHashHex)
	}
	summary, err := protocolseller.InspectDeliveryRequest(protocol.Facts{Now: time.Now()}, protocolseller.InspectDeliveryRequestInput{
		QuoteRaw: quoteRaw, RequestRaw: kind5, Seed: entry.Seed,
	})
	if err != nil {
		return nil, fmt.Errorf("sell: reject pool-less request: %w", err)
	}
	if summary.PaymentRequired {
		return nil, fmt.Errorf("sell: pool-less delivery requires a zero-amount request")
	}
	requestID := hex.EncodeToString(summary.ContentRequestID[:])
	base := deliveriesDir + "/free-" + requestID
	kind6Path := sessionPath(sessionID, base+"/kind6.bin")
	if existing, err := s.Sessions.Load(kind6Path); err == nil {
		return existing, nil
	}
	payloads, _, err := s.servePayloadsForHashes(ctx, sessionID, seedHashHex, summary.ContentHashes)
	if err != nil {
		return nil, err
	}
	artifact, _, err := protocolseller.PrepareDelivery(ctx, protocol.Facts{Now: time.Now()}, protocolseller.DeliveryInput{
		QuoteRaw: quoteRaw, RequestRaw: kind5, ContentPayloads: payloads, Seed: entry.Seed,
	}, s.Signer)
	if err != nil {
		return nil, fmt.Errorf("sell: prepare pool-less delivery: %w", err)
	}
	kind6 := artifact.Bytes()
	if err := s.Sessions.SaveExact(sessionPath(sessionID, base+"/quote.bin"), quoteRaw); err != nil {
		return nil, err
	}
	if err := s.Sessions.SaveExact(sessionPath(sessionID, base+"/kind5.bin"), kind5); err != nil {
		return nil, err
	}
	if err := s.Sessions.SaveExact(kind6Path, kind6); err != nil {
		return nil, err
	}
	return kind6, nil
}

// CompletePayment verifies exact Kind 7 against the saved delivery and
// persists the completed payment transaction as the pool's latest state.
func (s *Seller) CompletePayment(ctx context.Context, sessionID string, kind7 []byte) ([]byte, error) {
	bitfsdebug.Log("keymaster.cc-bitfs", "seller.payment.complete", func() any { return map[string]any{"sessionId": sessionID, "bytes": len(kind7)} })
	if err := s.validate(); err != nil {
		return nil, err
	}
	if err := validSessionID(sessionID); err != nil {
		return nil, err
	}
	authorizationID, err := authorizationIDOfUpdate(kind7)
	if err != nil {
		return nil, fmt.Errorf("sell: invalid kind7: %w", err)
	}
	paymentPath := sessionPath(sessionID, paymentsDir+"/"+authorizationID+".bin")
	if existing, err := s.Sessions.Load(paymentPath); err == nil {
		return existing, nil
	}
	recordRaw, err := s.Sessions.Load(sessionPath(sessionID, deliveriesDir+"/"+authorizationID+"/record.json"))
	if err != nil {
		return nil, fmt.Errorf("sell: no saved delivery for this payment: %w", err)
	}
	var record deliveryRecord
	if err := json.Unmarshal(recordRaw, &record); err != nil {
		return nil, fmt.Errorf("sell: delivery record is corrupt: %w", err)
	}
	kind5, err := s.Sessions.Load(record.Kind5Path)
	if err != nil {
		return nil, err
	}
	kind6, err := s.Sessions.Load(record.Kind6Path)
	if err != nil {
		return nil, err
	}
	quoteRaw, err := s.Sessions.Load(sessionPath(sessionID, deliveriesDir+"/"+authorizationID+"/quote.bin"))
	if errors.Is(err, os.ErrNotExist) {
		quoteRaw, err = s.loadQuote(sessionID)
	}
	if err != nil {
		return nil, err
	}
	poolEvidence, err := s.loadPool(sessionID)
	if err != nil {
		return nil, err
	}
	completeRaw, nextPool, err := protocolseller.CompletePayment(ctx, s.Facts(), protocolseller.CompletePaymentInput{
		Pool: *poolEvidence,
		Delivery: protocolseller.SellerDeliveryEvidence{
			RawKind1: quoteRaw, RawKind5: kind5, RawKind6: kind6,
		},
		RequestRaw: kind5,
		UpdateRaw:  kind7,
	}, s.Signer)
	if err != nil {
		return nil, fmt.Errorf("sell: complete payment: %w", err)
	}
	if err := s.Sessions.SaveExact(paymentPath, completeRaw); err != nil {
		return nil, err
	}
	// The latest payment pointer advances every round, so it is a state
	// snapshot rather than an immutable artifact.
	if err := s.Sessions.Save(sessionPath(sessionID, sessionLatestPayment), completeRaw); err != nil {
		return nil, err
	}
	if nextPool.Opening != nil {
		encoded, err := pool.EncodeOpeningProof(nextPool.Opening)
		if err != nil {
			return nil, err
		}
		if err := s.Sessions.SaveExact(sessionPath(sessionID, sessionOpeningName), encoded); err != nil {
			return nil, err
		}
	}
	return completeRaw, nil
}

// CloseBroadcastPendingError retains an unknown broadcast independently of
// the signed response. It does not claim settlement or close another pool's stream.
type CloseBroadcastPendingError struct {
	TxID  string
	Cause error
}

func (e *CloseBroadcastPendingError) Error() string {
	return fmt.Sprintf("sell: close %s remains unknown: %v", e.TxID, e.Cause)
}
func (e *CloseBroadcastPendingError) Unwrap() error { return e.Cause }

// CompleteClose answers exact Kind 12 with exact Kind 13 and broadcasts the
// close transaction (when a wallet port is configured). The buyer only
// observes it; the seller is the submitter.
func (s *Seller) CompleteClose(ctx context.Context, sessionID string, kind12 []byte) ([]byte, error) {
	bitfsdebug.Log("keymaster.cc-bitfs", "seller.close.complete", func() any { return map[string]any{"sessionId": sessionID, "bytes": len(kind12)} })
	if err := s.validate(); err != nil {
		return nil, err
	}
	if err := validSessionID(sessionID); err != nil {
		return nil, err
	}
	kind13Path := sessionPath(sessionID, sessionKind13Name)
	kind13, loadErr := s.Sessions.Load(kind13Path)
	if loadErr == nil {
		saved, err := s.Sessions.Load(sessionPath(sessionID, sessionKind12Name))
		if err != nil {
			return nil, fmt.Errorf("sell: cached close request unavailable: %w", err)
		}
		if !bytes.Equal(saved, kind12) {
			return nil, errors.New("sell: session already answered a different close request")
		}
	} else if !errors.Is(loadErr, os.ErrNotExist) {
		return nil, fmt.Errorf("sell: cached close response unavailable: %w", loadErr)
	}
	poolEvidence, err := s.loadPool(sessionID)
	if err != nil {
		return nil, err
	}
	if loadErr != nil {
		artifact, err := protocolseller.CompleteCloseArtifact(ctx, s.Facts(), protocolseller.CompleteCloseArtifactInput{
			Pool: *poolEvidence, RequestRaw: kind12,
		}, s.Signer)
		if err != nil {
			return nil, fmt.Errorf("sell: complete close: %w", err)
		}
		kind13 = artifact.Bytes()
	}
	// A cached signature is not a successful broadcast receipt. Reuse it below
	// through the same durable manager path; never sign a replayed close again.
	artifactResponse, err := wire.ParseAs(wire.PoolCloseResponse, kind13)
	if err != nil {
		return nil, err
	}
	response, err := wire.DecodePoolCloseResponse(artifactResponse)
	if err != nil {
		return nil, err
	}
	parsed, err := tx.NewTransactionFromBytes(response.CompleteCloseTransactionRaw)
	if err != nil {
		return nil, fmt.Errorf("sell: parse close transaction: %w", err)
	}
	if err := s.Sessions.SaveExact(sessionPath(sessionID, sessionKind12Name), kind12); err != nil {
		return nil, err
	}
	if err := s.Sessions.SaveExact(kind13Path, kind13); err != nil {
		return nil, err
	}
	if err := s.Sessions.SaveExact(sessionPath(sessionID, sessionCloseTxName), response.CompleteCloseTransactionRaw); err != nil {
		return nil, err
	}
	if s.SubmitClose != nil {
		feeRate := poolEvidence.Opening.MinerFeeRateSatoshisPerKilobyte
		if feeRate == 0 {
			feeRate = 1
		}
		submission := CloseSubmission{
			SessionID: sessionID, TxID: parsed.TxID().String(),
			Raw:              response.CompleteCloseTransactionRaw,
			FundingRaw:       poolEvidence.FundingTransactionRaw,
			LatestPaymentRaw: poolEvidence.LatestPaymentRawTx,
			MinerFeeRate:     feeRate,
		}
		if err := s.SubmitClose(ctx, submission); err != nil {
			var unknown *CloseBroadcastPendingError
			if ctx.Err() == nil && errors.As(err, &unknown) {
				return kind13, &CloseBroadcastPendingError{TxID: submission.TxID, Cause: unknown.Cause}
			}
			return nil, fmt.Errorf("sell: submit close %s: %w", submission.TxID, err)
		}
	}

	return kind13, nil
}

// servePayloads resolves the requested hashes from the catalog: the seed hash
// serves the seed bytes, block hashes serve their block from the file.
// The session binding (RootID/FilePath) is enforced: a deleted or replaced
// root never causes an in-flight session to switch to another root's
// same-named file. Delivery still verifies the requested block hash.
func (s *Seller) servePayloads(ctx context.Context, sessionID, seedHashHex string, kind5 []byte) ([][]byte, []byte, error) {
	hashes, err := contentHashesOf(kind5)
	if err != nil {
		return nil, nil, err
	}
	return s.servePayloadsForHashes(ctx, sessionID, seedHashHex, hashes)
}

func (s *Seller) servePayloadsForHashes(ctx context.Context, sessionID, seedHashHex string, hashes [][]byte) ([][]byte, []byte, error) {
	entry, err := s.Catalog.Preferred(ctx, seedHashHex)
	if err != nil {
		return nil, nil, err
	}
	if entry == nil {
		return nil, nil, fmt.Errorf("sell: catalog file for seed %s disappeared", seedHashHex)
	}
	if meta, merr := s.loadMeta(sessionID); merr == nil && meta.FilePath != "" {
		if entry.Path != meta.FilePath {
			return nil, nil, fmt.Errorf("sell: bound file %s 不可用，拒绝改用其他目录的同名文件", meta.FilePath)
		}
		if meta.RootID != "" && s.RootID != "" && meta.RootID != s.RootID {
			return nil, nil, fmt.Errorf("sell: 会话根绑定不一致，拒绝交付")
		}
	}
	payloads := make([][]byte, 0, len(hashes))
	needSeed := false
	for _, hash := range hashes {
		hashHex := hex.EncodeToString(hash)
		if hashHex == seedHashHex {
			payloads = append(payloads, append([]byte(nil), entry.Seed...))
			continue
		}
		payload, err := s.Catalog.ReadBlock(ctx, entry, hash)
		if err != nil {
			return nil, nil, err
		}
		payloads = append(payloads, payload)
		needSeed = true
	}
	var seed []byte
	if needSeed {
		seed = append([]byte(nil), entry.Seed...)
	}
	return payloads, seed, nil
}

func (s *Seller) saveMeta(meta sessionMeta) error {
	encoded, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return s.Sessions.SaveExact(sessionPath(meta.SessionID, sessionMetaName), append(encoded, '\n'))
}

func (s *Seller) loadMeta(sessionID string) (sessionMeta, error) {
	raw, err := s.Sessions.Load(sessionPath(sessionID, sessionMetaName))
	if err != nil {
		return sessionMeta{}, fmt.Errorf("sell: load session meta: %w", err)
	}
	var meta sessionMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return sessionMeta{}, fmt.Errorf("sell: decode session meta: %w", err)
	}
	if meta.SessionID != sessionID {
		return sessionMeta{}, errors.New("sell: session meta belongs to another session")
	}
	return meta, nil
}

func (s *Seller) loadOpening(sessionID string) (protocolseller.SellerOpeningEvidence, error) {
	kind2, err := s.Sessions.Load(sessionPath(sessionID, sessionKind2Name))
	if err != nil {
		return protocolseller.SellerOpeningEvidence{}, fmt.Errorf("sell: opening request is missing: %w", err)
	}
	kind3, err := s.Sessions.Load(sessionPath(sessionID, sessionKind3Name))
	if err != nil {
		return protocolseller.SellerOpeningEvidence{}, fmt.Errorf("sell: opening response is missing: %w", err)
	}
	return protocolseller.SellerOpeningEvidence{RawKind2: kind2, RawKind3: kind3}, nil
}

func (s *Seller) loadPool(sessionID string) (*protocolseller.SellerPoolEvidence, error) {
	openingRaw, err := s.Sessions.Load(sessionPath(sessionID, sessionOpeningName))
	if err != nil {
		return nil, fmt.Errorf("sell: pool opening is missing: %w", err)
	}
	opening, err := pool.DecodeOpeningProof(openingRaw)
	if err != nil {
		return nil, fmt.Errorf("sell: decode pool opening: %w", err)
	}
	fundingRaw, err := s.Sessions.Load(sessionPath(sessionID, sessionFundingRawName))
	if err != nil {
		return nil, fmt.Errorf("sell: funding bytes are missing: %w", err)
	}
	latest, err := s.Sessions.Load(sessionPath(sessionID, sessionLatestPayment))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return &protocolseller.SellerPoolEvidence{Opening: opening, FundingTransactionRaw: fundingRaw, LatestPaymentRawTx: latest}, nil
}

func mediaTypeFor(name string) string {
	mediaType := mime.TypeByExtension(strings.ToLower(filepath.Ext(name)))
	if index := strings.IndexByte(mediaType, ';'); index >= 0 {
		mediaType = mediaType[:index]
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if mediaType == "" || !strings.Contains(mediaType, "/") || len(mediaType) > 255 {
		return defaultMediaType
	}
	return mediaType
}

// MediaTypeForFileName 按文件名派生上报用 MIME，与报价条款一致。
// 采集提交只携带当前值，MIME 变化本身不触发提交。
func MediaTypeForFileName(name string) string {
	return mediaTypeFor(name)
}

func sanitizeName(name string) string {
	if index := strings.LastIndexAny(name, `/\`); index >= 0 {
		name = name[index+1:]
	}
	name = strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return -1
		}
		return character
	}, name)
	if name == "." || name == ".." {
		return ""
	}
	return name
}

func parseSats(value string) (uint64, error) {
	result, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("sell: invalid amount %q", value)
	}
	return result, nil
}

func seedHashBytes(hexValue string) []byte {
	raw, err := hex.DecodeString(hexValue)
	if err != nil {
		return nil
	}
	return raw
}

// authorizationIDOf recomputes the payment authorization id from exact Kind 5.
func authorizationIDOf(kind5 []byte) (string, error) {
	artifact, err := wire.ParseAs(wire.ContentRequest, kind5)
	if err != nil {
		return "", err
	}
	request, err := wire.DecodeContentRequest(artifact)
	if err != nil {
		return "", err
	}
	id, err := content.PaymentAuthorizationID(request.PaymentAuthorizationCBOR)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

// authorizationIDOfUpdate reads the referenced authorization id from exact
// Kind 7.
func authorizationIDOfUpdate(kind7 []byte) (string, error) {
	artifact, err := wire.ParseAs(wire.PaymentUpdate, kind7)
	if err != nil {
		return "", err
	}
	update, err := wire.DecodePaymentUpdate(artifact)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(update.PaymentAuthorizationID[:]), nil
}

// contentHashesOf decodes the ordered content hashes of exact Kind 5.
func contentHashesOf(kind5 []byte) ([][]byte, error) {
	artifact, err := wire.ParseAs(wire.ContentRequest, kind5)
	if err != nil {
		return nil, err
	}
	request, err := wire.DecodeContentRequest(artifact)
	if err != nil {
		return nil, err
	}
	authorization, err := content.DecodeNormalizedPaymentAuthorization(request.PaymentAuthorizationCBOR)
	if err != nil {
		return nil, err
	}
	return content.DecodeContentHashes(authorization.ContentHashesCBOR)
}
