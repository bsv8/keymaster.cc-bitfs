// BuyerPorts implements the kernel command ports with the real buyer
// execution layer. Protocol transport is injected through Peer, so the same
// ports work with a fake peer in tests and with a real libp2p session later.
package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"sync"
	"time"

	tx "github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv8/BitFSProtocol/buyer"
	"github.com/bsv8/BitFSProtocol/content"
	"github.com/bsv8/BitFSProtocol/protocol"
	"github.com/bsv8/BitFSProtocol/wire"

	"github.com/bsv8/keymaster.cc-bitfs/bitfs"
	"github.com/bsv8/keymaster.cc-bitfs/ledger"
	"github.com/bsv8/keymaster.cc-bitfs/output"
	"github.com/bsv8/keymaster.cc-download-scheduler/scheduler"
	manager "github.com/bsv8/keymaster.cc-utxo-manager/utxo"
)

const (
	// DefaultRefundDelayBlocks is the buyer's refund lock delay when the host
	// does not override it.
	DefaultRefundDelayBlocks = 5
	// deliveryDeadlineSeconds mirrors the browser client: the authorization
	// deadline is now + 60s, clamped to the quote expiry.
	deliveryDeadlineSeconds = 60
)

// QuoteRecord is the exact seller quote plus the buyer-selected pool keys.
type QuoteRecord struct {
	QuoteRaw         []byte
	SellerPublicKey  protocol.PublicKey
	ArbiterPublicKey protocol.PublicKey
	ExpiresAtUnix    int64
}

// QuoteSource resolves the exact signed quote for a seller session.
type QuoteSource interface {
	Quote(ctx context.Context, sellerID, sessionID string) (*QuoteRecord, error)
}

// ProgressPeer optionally reports real delivery bytes while the frame arrives.
type ProgressPeer interface {
	DeliverWithProgress(ctx context.Context, poolID string, kind5 []byte, progress func(bytes int64)) ([]byte, error)
}

// Peer carries protocol artifacts to one seller session. It must only return
// verified seller artifacts; the execution layer re-verifies everything.
type Peer interface {
	// Open sends exact Kind 2 and returns exact Kind 3.
	Open(ctx context.Context, poolID string, kind2 []byte) ([]byte, error)
	// Funding sends exact Kind 4 after the funding transaction was broadcast.
	Funding(ctx context.Context, poolID string, kind4 []byte) error
	// Deliver sends exact Kind 5 and returns exact Kind 6.
	Deliver(ctx context.Context, poolID string, kind5 []byte) ([]byte, error)
	// Payment sends exact Kind 7 so the seller can advance its own state.
	Payment(ctx context.Context, poolID string, kind7 []byte) error
	// Close sends exact Kind 12 and returns exact Kind 13.
	Close(ctx context.Context, poolID string, kind12 []byte) ([]byte, error)
}

// BuyerPorts executes scheduler commands on one download task.
type BuyerPorts struct {
	Task        *bitfs.BuyerTask
	Peer        Peer
	PeerFor     func(sessionID string) (Peer, error)
	RecoverPeer func(sellerID string) (Peer, error)
	Quotes      QuoteSource
	// Discover 只由内核 discover 命令调用，不在连接接受或池结清时自行发布。
	Discover func(context.Context) error
	peerMu   sync.Mutex
	peerByID map[string]Peer
	// Feed delivers one scheduler fact; it may advance the kernel and
	// execute follow-up commands synchronously.
	Feed func(event scheduler.Event) error
	// RequestState checks ownership again after network I/O, outside StateMu.
	RequestState func(context.Context, string) (string, error)
	// Settle confirms a command once its execution fact is persisted.
	Settle func(commandID string) error
	// Now returns scheduler milliseconds; defaults to the wall clock.
	Now func() int64
	// SeedHashHex is the task's seed identity.
	SeedHashHex string
	// ExecID scopes one purchase execution of the seed (e.g. "e1", "e2").
	// Kernel pool/request/command IDs restart at zero per execution, so every
	// host-side pool identity (ledger, journals, sessions) is namespaced with
	// the execution id. Events fed back into the kernel always carry the raw
	// kernel pool ID, never the namespaced form.
	ExecID string
	// RefundDelayBlocks overrides DefaultRefundDelayBlocks.
	RefundDelayBlocks uint32
	// Output enables automatic file assembly once every block is staged.
	Output output.Publisher
	// OnCommandError observes a swallowed command failure for diagnostics
	// (the scheduler only receives the protocol-level fact).
	OnCommandError func(command scheduler.Command, err error)
	// StateMu serializes local wallet/ledger/journal/store read-write against
	// other pools' commands. Network I/O runs outside the lock.
	StateMu *sync.Mutex
	// ContentBytes returns the total content bytes for a request, used to clamp
	// progress facts to the kernel's allowed range.
	ContentBytes func(ids []string) int64
}

func (p *BuyerPorts) lockState() func() {
	if p.StateMu == nil {
		return func() {}
	}
	p.StateMu.Lock()
	return p.StateMu.Unlock
}

func (p *BuyerPorts) noteError(command scheduler.Command, err error) {
	if p.OnCommandError != nil && err != nil {
		p.OnCommandError(command, err)
	}
}

func (p *BuyerPorts) validate() error {
	if p.Task == nil || (p.Peer == nil && p.PeerFor == nil) || p.Feed == nil || p.Settle == nil {
		return errors.New("host: task, peer, feed and settle are required")
	}
	if p.SeedHashHex == "" {
		return errors.New("host: seed hash is required")
	}
	if !ValidateExecID(p.ExecID) {
		return errors.New("host: valid exec id is required")
	}
	return nil
}

// poolIDOrEmpty 返回命令绑定的费用池 ID；无池（零额）命令返回空串。
func poolIDOrEmpty(command scheduler.Command) string {
	if command.PoolID == nil {
		return ""
	}
	return *command.PoolID
}

func (p *BuyerPorts) peerForSession(sessionID string) (Peer, error) {
	if p.PeerFor != nil {
		return p.PeerFor(sessionID)
	}
	if p.Peer == nil {
		return nil, errors.New("host: peer is required")
	}
	return p.Peer, nil
}

func (p *BuyerPorts) bindPeer(poolID string, peer Peer) {
	p.peerMu.Lock()
	defer p.peerMu.Unlock()
	if p.peerByID == nil {
		p.peerByID = map[string]Peer{}
	}
	p.peerByID[poolID] = peer
}

func (p *BuyerPorts) isRecoveredPool(poolID string) bool {
	p.peerMu.Lock()
	defer p.peerMu.Unlock()
	return p.RecoverPeer != nil && p.peerByID[poolID] == nil
}

func (p *BuyerPorts) peerForPool(poolID string) (Peer, error) {
	p.peerMu.Lock()
	peer := p.peerByID[poolID]
	p.peerMu.Unlock()
	if peer != nil {
		return peer, nil
	}
	if p.Peer != nil {
		return p.Peer, nil
	}
	if p.RecoverPeer != nil {
		unlock := p.lockState()
		record, ok := p.Task.Ledger.Pools()[poolID]
		unlock()
		if ok {
			return p.RecoverPeer(record.SellerID)
		}
	}
	return nil, fmt.Errorf("host: no peer bound for pool %s", poolID)
}

func (p *BuyerPorts) now() int64 {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now().UnixMilli()
}

func (p *BuyerPorts) emit(eventID string, event scheduler.Event) error {
	event.EventID = eventID
	return p.Feed(event)
}

func boolPtr(value bool) *bool { return &value }

func (p *BuyerPorts) settle(commandID string) error {
	return p.Settle(commandID)
}

// DiscoverQuotes 只执行策略器的一次查询意图；真实失败回灌后不在宿主循环重试。
func (p *BuyerPorts) DiscoverQuotes(ctx context.Context, command scheduler.Command) error {
	if err := p.validate(); err != nil {
		return err
	}
	var err error
	if p.Discover == nil {
		err = errors.New("host: quote discovery is unavailable")
	} else {
		err = p.Discover(ctx)
	}
	kind := "quotes-requested"
	if err != nil {
		kind = "quotes-request-failed"
		if p.OnCommandError != nil {
			p.OnCommandError(command, err)
		}
	}
	if feedErr := p.emit("quote-discovery-"+command.CommandID, scheduler.Event{Type: kind, CommandID: command.CommandID}); feedErr != nil {
		return feedErr
	}
	return p.settle(command.CommandID)
}

// OpenPool runs the full opening: exact Kind 2 -> seller Kind 3 -> funding
// broadcast. A failure before the funding transaction is handed out releases
// the intent; a failure afterwards is reported as an unknown funding result so
// the pool is never silently re-opened.
func (p *BuyerPorts) OpenPool(ctx context.Context, command scheduler.Command) error {
	if err := p.validate(); err != nil {
		return err
	}
	poolID := p.xpool(poolIDOrEmpty(command))
	amount, err := positiveSats(command.Amount)
	if err != nil {
		return fmt.Errorf("host: open command amount: %w", err)
	}
	peer, err := p.peerForSession(command.SessionID)
	if err != nil {
		return p.openFailed(command, true, "peer-unavailable")
	}
	if p.Quotes == nil {
		return errors.New("host: quote source is required")
	}
	record, err := p.Quotes.Quote(ctx, command.SellerID, command.SessionID)
	if err == nil && record.ArbiterPublicKey == (protocol.PublicKey{}) {
		err = errors.New("host: positive batch requires a trusted arbiter")
		p.noteError(command, err)
	}
	if err == nil {
		// Remember the seller's recommended filename for finalization.
		if verified, verifyErr := buyer.AcceptQuote(p.Task.Facts(), record.QuoteRaw); verifyErr == nil {
			unlock := p.lockState()
			if exists, _ := p.Task.Store.Exists("output/preferred-name"); !exists {
				_ = p.Task.Store.Save("output/preferred-name", []byte(verified.Terms().RecommendedFilename))
			}
			unlock()
		}
	}
	if err != nil {
		// A quote that cannot be resolved is not usable: take the seller
		// offline so the kernel stops re-opening pools from it until a fresh
		// quote arrives.
		if err := p.emit("seller-offline-"+command.SellerID, scheduler.Event{
			Type: "seller", SellerID: command.SellerID, Online: boolPtr(false),
		}); err != nil {
			return err
		}
		return p.openFailed(command, true, "quote-unavailable")
	}
	delay := p.RefundDelayBlocks
	if delay == 0 {
		delay = DefaultRefundDelayBlocks
	}
	refundLockTime, err := refundLockHeight(int64(p.Task.Facts().BlockHeight), delay)
	if err != nil {
		return p.openFailed(command, true, "refund-lock-invalid")
	}
	unlock := p.lockState()
	preparation, err := p.Task.PreparePool(ctx, bitfs.PreparePoolInput{
		PoolID:             poolID,
		SellerID:           command.SellerID,
		SessionID:          command.SessionID,
		QuoteRaw:           record.QuoteRaw,
		SellerPublicKey:    record.SellerPublicKey,
		ArbiterPublicKey:   record.ArbiterPublicKey,
		PoolAmountSatoshis: amount,
		ExpiryLockTime:     refundLockTime,
	})
	unlock()
	if err != nil {
		var fundingError *manager.Error
		if errors.As(err, &fundingError) && (fundingError.Code == manager.ErrInsufficient || fundingError.Code == manager.ErrNoUTXOs) {
			return p.openFailed(command, true, "insufficient-funds")
		}
		return p.openFailed(command, true, "prepare-failed")
	}
	p.bindPeer(poolID, peer)
	kind3, err := peer.Open(ctx, poolID, preparation.Kind2)
	if err != nil {
		// The funding was never broadcast: release the prepared inputs so a
		// retry can build a new funding transaction.
		p.Task.Wallet.Release(preparation.Funding)
		return p.openFailed(command, true, "peer-failed")
	}
	unlock = p.lockState()
	completion, err := p.Task.CompletePool(ctx, preparation, kind3)
	unlock()
	if err != nil {
		// The funding transaction may already be in flight: report an unknown
		// result instead of pretending it was released.
		return p.unknown(command, poolIDOrEmpty(command))
	}
	if err := peer.Funding(ctx, poolID, completion.Kind4); err != nil {
		// The pool is open on chain but the seller did not acknowledge it;
		// never silently continue as if the session existed.
		return p.unknown(command, poolIDOrEmpty(command))
	}
	actualOpeningFee := strconv.FormatUint(preparation.Funding.Fee, 10)
	if err := p.emit("opened-"+poolIDOrEmpty(command), scheduler.Event{
		Type:             "opened",
		PoolID:           poolIDOrEmpty(command),
		CommandID:        command.CommandID,
		ActualOpeningFee: &actualOpeningFee,
	}); err != nil {
		return err
	}
	return p.settle(command.CommandID)
}

func (p *BuyerPorts) openFailed(command scheduler.Command, released bool, reason string) error {
	if err := p.emit("open-failed-"+poolIDOrEmpty(command)+"-"+reason, scheduler.Event{
		Type:              "open-failed",
		PoolID:            poolIDOrEmpty(command),
		CommandID:         command.CommandID,
		Released:          &released,
		InsufficientFunds: reason == "insufficient-funds",
	}); err != nil {
		return err
	}
	return p.settle(command.CommandID)
}

// DispatchDownload requests one content batch: exact Kind 5 -> seller Kind 6
// -> verification, durable staging, then the local payment journal. Payments are never broadcast.
//
// The port is idempotent: a batch whose rounds are already journaled only
// re-emits the delivery fact, and a payment-update send failure never turns a
// paid round into a safe-to-retry purchase.
func (p *BuyerPorts) DispatchDownload(ctx context.Context, command scheduler.Command) error {
	if command.Quote == nil || command.Quote.MaxBlocks < 1 {
		return errors.New("host: missing batch limit")
	}
	limit := command.Quote.MaxBlocks
	if int64(len(command.ContentIDs)) > limit {
		command.ContentIDs = command.ContentIDs[:limit]
	}
	if err := p.validate(); err != nil {
		return err
	}
	if command.PoolID == nil {
		return p.dispatchPoolLess(ctx, command)
	}
	poolID := p.xpool(poolIDOrEmpty(command))
	peer, err := p.peerForPool(poolID)
	if err != nil {
		return p.downloadRejected(command, err, false, "peer")
	}
	started := p.now()
	unlock := p.lockState()
	if err := bitfs.ReconcilePoolLedger(p.Task, poolID); err != nil {
		unlock()
		return p.downloadRejected(command, err, false, "ledger")
	}
	// Finish a pending round from its persisted verified bundle first: it may
	// already contain the delivered bytes and its local payment.
	if _, err := bitfs.CompletePendingRound(ctx, p.Task, poolID, func(kind7 []byte) error {
		artifact, err := wire.ParseAs(wire.PaymentUpdate, kind7)
		if err != nil {
			return err
		}
		return peer.Payment(ctx, poolID, artifact.Bytes())
	}); err != nil {
		unlock()
		return p.downloadRejected(command, err, false, "pending-recovery")
	}
	purchased, err := bitfs.PurchasedHashes(p.Task.Store, poolID)
	if err != nil {
		unlock()
		return p.downloadRejected(command, err, false, "journal")
	}
	allPurchased := len(command.ContentIDs) > 0
	anyPurchased := false
	for _, id := range command.ContentIDs {
		if purchased[id] {
			anyPurchased = true
		} else {
			allPurchased = false
		}
	}
	if allPurchased {
		// Idempotent re-emit: accepted bytes come from the staged verified
		// bytes (purchased implies staged). Missing staged bytes mean storage
		// loss; keep the funds-safe unresolved path instead of inventing a fact.
		var acceptedBlockBytes int64
		for _, id := range command.ContentIDs {
			if id == p.SeedHashHex {
				continue
			}
			staged, loadErr := p.Task.Store.Load("staging/" + id)
			if loadErr != nil {
				unlock()
				return p.downloadRejected(command, loadErr, false, "staging")
			}
			acceptedBlockBytes += int64(len(staged))
		}
		unlock()
		return p.emitDeliveryAndSettle(command, started, acceptedBlockBytes)
	}
	if anyPurchased {
		unlock()
		return p.downloadRejected(command, errors.New("host: batch is only partially journaled"), false, "partial-journal")
	}
	pending, err := bitfs.PendingContentRequest(p.Task.Store, poolID)
	if err != nil {
		unlock()
		return p.downloadRejected(command, err, false, "pending")
	}
	pendingAtStart := pending != nil

	facts := p.Task.Facts()
	meta, err := bitfs.LoadPoolMeta(p.Task.Store, poolID)
	if err != nil {
		unlock()
		return p.downloadRejected(command, err, false, "pool")
	}
	// 新命令按请求自己的报价取证，池元数据仅保留开池时的原始归属。
	// 没有Quote的历史outbox仍使用其原始报价，绝不替换为最新条款。
	quoteRaw, err := meta.QuoteRaw()
	var pendingDeadline int64
	if pendingAtStart {
		quoteRaw, pendingDeadline, err = bitfs.PendingRequestTerms(p.Task.Store, meta, pending)
	} else if command.Quote != nil {
		if p.Quotes == nil {
			unlock()
			return p.downloadRejected(command, errors.New("host: request quote source unavailable"), !pendingAtStart, "quote")
		}
		record, quoteErr := p.Quotes.Quote(ctx, command.Quote.SellerID, command.Quote.SessionID)
		if quoteErr != nil {
			unlock()
			return p.downloadRejected(command, quoteErr, !pendingAtStart, "quote")
		}
		quoteRaw, err = record.QuoteRaw, nil
	}
	if err != nil {
		unlock()
		return p.downloadRejected(command, err, false, "quote")
	}
	verified, err := buyer.AcceptQuote(facts, quoteRaw)
	if err != nil {
		if pendingAtStart {
			delivered, resolveErr := bitfs.ResolveExpiredPending(p.Task, poolID, "quote expired while a pending round existed")
			if resolveErr != nil {
				unlock()
				return p.downloadRejected(command, resolveErr, false, "pending-responsibility")
			}
			if delivered {
				unlock()
				return p.downloadRejected(command, err, false, "pending-responsibility")
			}
		}
		unlock()
		return p.downloadRejected(command, err, false, "quote-expired")
	}
	hashes := make([][]byte, 0, len(command.ContentIDs))
	seedOnly := true
	for _, id := range command.ContentIDs {
		hash, err := hex.DecodeString(id)
		if err != nil || len(hash) != 32 {
			unlock()
			return fmt.Errorf("host: content id %q is not a 32-byte hash", id)
		}
		hashes = append(hashes, hash)
		if id != p.SeedHashHex {
			seedOnly = false
		}
	}
	var seed []byte
	if !seedOnly {
		seed, err = p.Task.Store.Load("staging/seed")
		if err != nil {
			unlock()
			return p.downloadRejected(command, err, false, "seed")
		}
	}
	actualPrice, priceErr := content.ContentHashesPriceSatoshis(ctx, verified.Terms(), hashes, seed)
	if priceErr != nil {
		unlock()
		return p.downloadRejected(command, priceErr, !pendingAtStart, "prices")
	}
	expectedPrice, priceErr := paidForBatch(command, command.ContentIDs)
	if priceErr != nil || !expectedPrice.IsUint64() || expectedPrice.Uint64() != actualPrice {
		unlock()
		return p.downloadRejected(command, errors.New("host: request quote and approved content prices disagree"), !pendingAtStart, "prices")
	}
	// The authorization deadline is a protocol fact in Unix seconds; the
	// scheduler's event times are monotonic milliseconds.
	nowUnix := p.Task.Facts().Now.Unix()
	deadline := nowUnix + deliveryDeadlineSeconds
	if pendingAtStart {
		deadline = pendingDeadline
	}
	if expires := verified.Terms().QuoteExpiresAtUnixSeconds; deadline > expires {
		deadline = expires
	}
	if deadline <= nowUnix {
		safeToRetry := !pendingAtStart
		if pendingAtStart {
			delivered, resolveErr := bitfs.ResolveExpiredPending(p.Task, poolID, "delivery deadline passed while a pending round existed")
			if resolveErr != nil {
				unlock()
				return p.downloadRejected(command, resolveErr, false, "pending-responsibility")
			}
			if delivered {
				unlock()
				return p.downloadRejected(command, errors.New("host: delivered pending round has no payment authorization left"), false, "pending-responsibility")
			}
			safeToRetry = true
		}
		unlock()
		return p.downloadRejected(command, errors.New("host: delivery deadline already passed"), safeToRetry, "deadline")
	}
	request, err := p.Task.PrepareContentRequest(ctx, bitfs.ContentRequestInput{
		QuoteRaw:         quoteRaw,
		PoolID:           poolID,
		ContentHashes:    hashes,
		DeliveryDeadline: content.UnixSeconds(deadline),
		Seed:             seed,
	})
	if err != nil {
		unlock()
		return p.downloadRejected(command, err, !pendingAtStart, "prepare")
	}
	unlock()

	var kind6 []byte
	var totalBytes int64
	if p.ContentBytes != nil {
		totalBytes = p.ContentBytes(command.ContentIDs)
	}
	if progressPeer, ok := peer.(ProgressPeer); ok {
		var lastProgress int64
		kind6, err = progressPeer.DeliverWithProgress(ctx, poolID, request.Kind5, func(bytes int64) {
			// Unknown total only disables clamping, never progress itself:
			// seed bytes are unknown, but stall detection still needs progress.
			if totalBytes > 0 && bytes > totalBytes {
				bytes = totalBytes
			}
			if bytes <= lastProgress {
				return
			}
			lastProgress = bytes
			_ = p.emit(fmt.Sprintf("progress-%s-%d", command.RequestID, bytes), scheduler.Event{
				Type: "progress", RequestID: command.RequestID, Bytes: &bytes,
			})
		})
	} else {
		kind6, err = peer.Deliver(ctx, poolID, request.Kind5)
	}
	if err != nil {
		// The exact Kind 5 is already persisted; the seller may have delivered.
		// This is never a safe automatic retry: recovery must first resolve the
		// pending authorization.
		return p.downloadRejected(command, err, false, "deliver")
	}

	unlock = p.lockState()
	result, err := p.Task.CompleteDelivery(ctx, bitfs.DeliveryInput{
		PoolID: poolID,
		Kind5:  request.Kind5,
		Kind6:  kind6,
		Seed:   seed,
	})
	if err != nil {
		authorizationID, idErr := bitfs.AuthorizationIDOfKind5(request.Kind5)
		_, journaled, journalErr := bitfs.JournaledRound(p.Task.Store, poolID, authorizationID)
		if idErr == nil && journalErr == nil && journaled {
			// The round is journaled: the local payment exists even though a
			// later step failed. Never let the kernel buy the batch again.
			// The persisted bundle carries the verified payloads for the
			// accepted-bytes fact (journaled implies the bundle was saved).
			bundle, bundleErr := bitfs.LoadDeliveryBundle(p.Task.Store, poolID, authorizationID)
			if bundleErr != nil {
				unlock()
				p.noteError(command, bundleErr)
				return p.downloadRejected(command, bundleErr, false, "delivery")
			}
			unlock()
			p.noteError(command, err)
			return p.emitDeliveryAndSettle(command, started, p.acceptedBlockBytes(command, bundle.Payloads))
		}
		unlock()
		return p.downloadRejected(command, err, false, "delivery")
	}
	// CompleteDelivery stages the verified bytes before advancing the payment
	// journal, so the port only assembles once the staged content is complete.
	// A complete staged file is finalized as soon as it exists; an assembly
	// problem is diagnostic and never rolls back a verified payment round.
	if _, err := p.completeFileIfReadyLocked(ctx); err != nil {
		p.noteError(command, err)
	}
	paid, err := paidForBatch(command, command.ContentIDs)
	if err != nil {
		unlock()
		return p.downloadRejected(command, err, false, "prices")
	}
	if committed := result.CommittedSatoshis; committed != 0 && new(big.Int).SetUint64(committed).Cmp(paid) != 0 {
		// The kernel's prices and the protocol payment disagree: report the
		// unknown result instead of inventing a fact or buying again.
		unlock()
		return p.downloadRejected(command, errors.New("host: kernel price and protocol payment disagree"), false, "price-mismatch")
	}
	unlock()
	if err := peer.Payment(ctx, poolID, result.Kind7); err != nil {
		// The payment update is local evidence and the round is journaled; the
		// seller state can be re-established from the saved Kind 7 on reconnect.
		p.noteError(command, err)
	}
	return p.emitDeliveryAndSettle(command, started, p.acceptedBlockBytes(command, result.Payloads))
}

// dispatchPoolLess runs one zero-amount unified round without any fee pool:
// the protocol independently verifies the batch amount is zero, the exact
// Kind 5 is persisted before sending, and the verified Kind 6 is staged
// without a payment journal or Kind 7. No funding capability is required.
func (p *BuyerPorts) dispatchPoolLess(ctx context.Context, command scheduler.Command) error {
	started := p.now()
	// 调度请求与已签 Kind 5 一一绑定，恢复优先补齐已验货批次。
	requestPath := fmt.Sprintf("requests/%x.bin", sha256.Sum256([]byte(p.ExecID+"/"+command.RequestID)))
	saved, err := p.Task.Store.Load(requestPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(saved) > 0 {
		unlock := p.lockState()
		result, err := p.Task.ResumeVerifiedDelivery(ctx, saved)
		if err == nil && result != nil {
			if _, commitErr := p.completeFileIfReadyLocked(ctx); commitErr != nil {
				p.noteError(command, commitErr)
			}
		}
		unlock()
		if err != nil {
			return err
		}
		if result != nil {
			return p.emitDeliveryAndSettle(command, started, p.acceptedBlockBytes(command, result.Payloads))
		}
	}
	peer, err := p.peerForSession(command.Quote.SessionID)
	if err != nil {
		return p.downloadRejected(command, err, true, "peer")
	}
	if p.Quotes == nil {
		return p.downloadRejected(command, errors.New("host: request quote source unavailable"), true, "quote")
	}
	record, err := p.Quotes.Quote(ctx, command.Quote.SellerID, command.Quote.SessionID)
	if err != nil {
		return p.downloadRejected(command, err, true, "quote")
	}
	facts := protocol.Facts{Now: time.Now()}
	verified, err := buyer.AcceptQuote(facts, record.QuoteRaw)
	if err != nil {
		return p.downloadRejected(command, err, true, "quote-expired")
	}
	hashes := make([][]byte, 0, len(command.ContentIDs))
	seedOnly := true
	for _, id := range command.ContentIDs {
		hash, err := hex.DecodeString(id)
		if err != nil || len(hash) != 32 {
			return fmt.Errorf("host: content id %q is not a 32-byte hash", id)
		}
		hashes = append(hashes, hash)
		if id != p.SeedHashHex {
			seedOnly = false
		}
	}
	var seed []byte
	if !seedOnly {
		seed, err = p.Task.Store.Load("staging/seed")
		if err != nil {
			return p.downloadRejected(command, err, true, "seed")
		}
	}
	actualPrice, priceErr := content.ContentHashesPriceSatoshis(ctx, verified.Terms(), hashes, seed)
	if priceErr != nil {
		return p.downloadRejected(command, priceErr, true, "prices")
	}
	expectedPrice, priceErr := paidForBatch(command, command.ContentIDs)
	if priceErr != nil || !expectedPrice.IsUint64() || expectedPrice.Uint64() != actualPrice {
		return p.downloadRejected(command, errors.New("host: request quote and approved content prices disagree"), true, "prices")
	}
	if actualPrice != 0 {
		return p.downloadRejected(command, errors.New("host: pool-less dispatch requires a zero-amount batch"), false, "prices")
	}
	nowUnix := facts.Now.Unix()
	deadline := nowUnix + deliveryDeadlineSeconds
	if expires := verified.Terms().QuoteExpiresAtUnixSeconds; deadline > expires {
		deadline = expires
	}
	if deadline <= nowUnix {
		return p.downloadRejected(command, errors.New("host: delivery deadline already passed"), true, "deadline")
	}
	if len(saved) == 0 {
		request, err := p.Task.PrepareContentRequest(ctx, bitfs.ContentRequestInput{
			QuoteRaw:         record.QuoteRaw,
			ContentHashes:    hashes,
			DeliveryDeadline: content.UnixSeconds(deadline),
			Seed:             seed,
		})
		if err != nil {
			return p.downloadRejected(command, err, true, "prepare")
		}
		saved = request.Kind5
		if err := p.Task.Store.SaveExact(requestPath, saved); err != nil {
			return err
		}
	}
	kind6, err := peer.Deliver(ctx, command.RequestID, saved)
	if err != nil {
		return p.downloadRejected(command, err, true, "deliver")
	}
	if p.RequestState != nil {
		state, err := p.RequestState(ctx, command.RequestID)
		if err != nil {
			return err
		}
		if state == "rejected" || state == "settled" {
			return p.settle(command.CommandID)
		}
	}
	unlock := p.lockState()
	result, err := p.Task.CompleteDelivery(ctx, bitfs.DeliveryInput{
		PoolID: "",
		Kind5:  saved,
		Kind6:  kind6,
		Seed:   seed,
	})
	if err != nil {
		recovered, recoveryErr := p.Task.ResumeVerifiedDelivery(ctx, saved)
		if recoveryErr != nil {
			unlock()
			return recoveryErr
		}
		if recovered == nil {
			unlock()
			return p.downloadRejected(command, err, true, "delivery")
		}
		result = recovered
	}
	if _, err := p.completeFileIfReadyLocked(ctx); err != nil {
		p.noteError(command, err)
	}
	unlock()
	if result.PaymentRequired {
		return p.downloadRejected(command, errors.New("host: pool-less delivery unexpectedly requires payment"), false, "delivery")
	}
	return p.emitDeliveryAndSettle(command, started, p.acceptedBlockBytes(command, result.Payloads))
}

// acceptedBlockBytes sums verified block payload lengths for the accepted batch
// (index-aligned with command.ContentIDs), excluding the seed and counting
// each unique purchase once. Payloads are already hash-verified at this point.
func (p *BuyerPorts) acceptedBlockBytes(command scheduler.Command, payloads [][]byte) int64 {
	var total int64
	for index, id := range command.ContentIDs {
		if id == p.SeedHashHex || index >= len(payloads) {
			continue
		}
		total += int64(len(payloads[index]))
	}
	return total
}

func (p *BuyerPorts) emitDeliveryAndSettle(command scheduler.Command, started int64, acceptedBlockBytes int64) error {
	paid, err := paidForBatch(command, command.ContentIDs)
	if err != nil {
		return p.downloadRejected(command, err, false, "prices")
	}
	ended := p.now()
	if started >= ended {
		started = ended - 1
	}
	if started < 0 {
		started = 0
	}
	if err := p.emit("delivery-"+command.RequestID, scheduler.Event{
		Type:               "delivery",
		RequestID:          command.RequestID,
		Accepted:           append([]string(nil), command.ContentIDs...),
		Paid:               paid.String(),
		AcceptedBlockBytes: &acceptedBlockBytes,
		StartedAt:          started,
		EndedAt:            ended,
	}); err != nil {
		return err
	}
	return p.settle(command.CommandID)
}

// downloadRejected reports a failed download round. safeToRetry must be false
// whenever an authorization, delivery or payment may already exist: marking
// such a round safe would let the kernel authorize the same content again.
func (p *BuyerPorts) downloadRejected(command scheduler.Command, cause error, safeToRetry bool, reason string) error {
	p.noteError(command, cause)
	if err := p.emit("rejected-"+command.RequestID+"-"+reason, scheduler.Event{
		Type:        "request-rejected",
		RequestID:   command.RequestID,
		SafeToRetry: &safeToRetry,
	}); err != nil {
		return err
	}
	return p.settle(command.CommandID)
}

func (p *BuyerPorts) unknown(command scheduler.Command, poolID string) error {
	if err := p.emit("unknown-"+command.CommandID, scheduler.Event{
		Type:      "unknown",
		PoolID:    poolID,
		CommandID: command.CommandID,
	}); err != nil {
		return err
	}
	return p.settle(command.CommandID)
}

// AssembleNow finalizes the download if every block is staged.
func (p *BuyerPorts) AssembleNow(ctx context.Context) (*output.Result, error) {
	return p.completeFileIfReady(ctx)
}

func (p *BuyerPorts) completeFileIfReady(ctx context.Context) (*output.Result, error) {
	unlock := p.lockState()
	defer unlock()
	return p.completeFileIfReadyLocked(ctx)
}

func (p *BuyerPorts) completeFileIfReadyLocked(ctx context.Context) (*output.Result, error) {
	if p.Output == nil || p.Task == nil || p.Task.Store == nil {
		return nil, nil
	}
	preferred := p.SeedHashHex
	if raw, err := p.Task.Store.Load("output/preferred-name"); err == nil && len(raw) > 0 {
		preferred = string(raw)
	}
	result, err := p.Output.Complete(ctx, p.SeedHashHex, preferred)
	if errors.Is(err, output.ErrIncomplete) {
		return nil, nil
	}
	return result, err
}

// DrainPool stops new dispatches for one pool; in-flight requests finish on
// their own. The kernel already marked the pool as draining when it emitted
// the command, so the intent is complete once recorded.
func (p *BuyerPorts) DrainPool(_ context.Context, command scheduler.Command) error {
	if err := p.validate(); err != nil {
		return err
	}
	return p.settle(command.CommandID)
}

// ClosePool requests exact Kind 12, verifies exact Kind 13, persists the close
// transaction and observes the seller broadcast. returned/spent are derived
// from the ledger, never from the kernel's own numbers.
func (p *BuyerPorts) ClosePool(ctx context.Context, command scheduler.Command) error {
	if err := p.validate(); err != nil {
		return err
	}
	poolID := p.xpool(poolIDOrEmpty(command))
	peer, err := p.peerForPool(poolID)
	if err != nil {
		return p.closeUnknown(command, err)
	}
	unlock := p.lockState()
	if err := bitfs.ReconcilePoolLedger(p.Task, poolID); err != nil {
		unlock()
		return p.closeUnknown(command, err)
	}
	if poolRecord, ok := p.Task.Ledger.Pools()[poolID]; ok && poolRecord.State == ledger.PoolClosed && poolRecord.RecoveryTxID != "" {
		// A previous attempt persisted the close but the closed fact did not
		// reach the kernel: re-emit it instead of sending a second Kind 12.
		unlock()
		return p.emitClosedFromLedger(command, poolRecord)
	}
	// Never close over an accepted but unjournaled round: it may already be a
	// seller delivery and an outstanding buyer obligation.
	if _, err := bitfs.CompletePendingRound(ctx, p.Task, poolID, func(kind7 []byte) error {
		artifact, err := wire.ParseAs(wire.PaymentUpdate, kind7)
		if err != nil {
			return err
		}
		return peer.Payment(ctx, poolID, artifact.Bytes())
	}); err != nil {
		unlock()
		return p.closeUnknown(command, err)
	}
	if pending, err := bitfs.PendingContentRequest(p.Task.Store, poolID); err != nil {
		unlock()
		return p.closeUnknown(command, err)
	} else if pending != nil {
		unlock()
		return errors.New("host: refusing to close with an accepted but unjournaled round")
	}
	var priorPayment []byte
	if p.isRecoveredPool(poolID) {
		state, err := bitfs.LoadPoolState(p.Task.Store, poolID)
		if err != nil {
			unlock()
			return p.closeUnknown(command, err)
		}
		if len(state.Journal) != 0 {
			priorPayment, err = p.Task.Store.Load(state.Journal[len(state.Journal)-1].Kind7Path)
			if err != nil {
				unlock()
				return p.closeUnknown(command, err)
			}
		}
	}
	preparation, err := p.Task.PrepareClose(ctx, poolID)
	unlock()
	if err != nil {
		return p.closeUnknown(command, err)
	}
	if len(priorPayment) != 0 {
		if err := peer.Payment(ctx, poolID, priorPayment); err != nil {
			return p.closeUnknown(command, err)
		}
	}
	kind13, err := peer.Close(ctx, poolID, preparation.Kind12)
	if err != nil {
		return p.closeUnknown(command, err)
	}
	unlock = p.lockState()
	completion, err := p.Task.CompleteClose(ctx, poolID, kind13)
	if err != nil {
		unlock()
		return p.closeUnknown(command, err)
	}
	if !completion.Closed {
		unlock()
		// Kind 13 is already verified and saved. The seller's broadcast can
		// precede WoC indexing; only observe that exact txid, never re-sign
		// or re-broadcast. Do not hold state while waiting between reads.
		observeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		retryDelay := time.Second
		for !completion.Closed {
			timer := time.NewTimer(retryDelay)
			retryDelay = min(retryDelay*2, 8*time.Second)
			select {
			case <-observeCtx.Done():
				timer.Stop()
				return p.closeUnknown(command, fmt.Errorf("host: close transaction observation: %w", observeCtx.Err()))
			case <-timer.C:
			}
			release := p.lockState()
			completion.Closed, err = p.Task.ReconcileClose(observeCtx, poolID)
			release()
			if err != nil {
				return p.closeUnknown(command, err)
			}
		}
		unlock = p.lockState()
	}
	poolRecord, ok := p.Task.Ledger.Pools()[poolID]
	if !ok {
		unlock()
		return p.closeUnknown(command, err)
	}
	parsed, err := tx.NewTransactionFromBytes(completion.Transaction)
	if err != nil {
		unlock()
		return p.closeUnknown(command, err)
	}
	if len(parsed.Inputs) != 1 {
		unlock()
		return p.closeUnknown(command, err)
	}
	var outputs uint64
	for _, output := range parsed.Outputs {
		outputs += output.Satoshis
	}
	if outputs > poolRecord.Amount {
		unlock()
		return p.closeUnknown(command, err)
	}
	spent := poolRecord.Amount - outputs
	if poolRecord.Committed > poolRecord.Amount-spent {
		unlock()
		return p.closeUnknown(command, err)
	}
	returned := poolRecord.Amount - spent - poolRecord.Committed
	unlock()
	if err := p.emit("closed-"+poolIDOrEmpty(command), scheduler.Event{
		Type:      "closed",
		PoolID:    poolIDOrEmpty(command),
		CommandID: command.CommandID,
		Returned:  new(big.Int).SetUint64(returned).String(),
		Spent:     new(big.Int).SetUint64(spent).String(),
	}); err != nil {
		return err
	}
	if err := p.emit("refund-"+poolIDOrEmpty(command), scheduler.Event{
		Type:   "refund-available",
		PoolID: poolIDOrEmpty(command),
	}); err != nil {
		return err
	}
	return p.settle(command.CommandID)
}

func (p *BuyerPorts) closeUnknown(command scheduler.Command, cause error) error {
	p.noteError(command, cause)
	return p.unknown(command, poolIDOrEmpty(command))
}

// refundLockHeight derives the block-height refund lock: current height plus
// the delay, kept inside the block-height lock range.
func refundLockHeight(current int64, delayBlocks uint32) (protocol.RefundLockTime, error) {
	if current <= 0 || delayBlocks == 0 {
		return 0, errors.New("host: invalid refund lock inputs")
	}
	height := current + int64(delayBlocks)
	if height <= 0 || height >= 500_000_000 {
		return 0, errors.New("host: refund lock height is out of range")
	}
	return protocol.RefundLockTime(uint32(height)), nil
}

func positiveSats(value string) (uint64, error) {
	amount, ok := new(big.Int).SetString(value, 10)
	if !ok || amount.Sign() <= 0 {
		return 0, fmt.Errorf("invalid amount %q", value)
	}
	return amount.Uint64(), nil
}

func paidForBatch(command scheduler.Command, accepted []string) (*big.Int, error) {
	total := big.NewInt(0)
	for _, id := range accepted {
		price, ok := command.Prices[id]
		if !ok {
			return nil, fmt.Errorf("host: command has no price for content %q", id)
		}
		value, ok := new(big.Int).SetString(string(price), 10)
		if !ok || value.Sign() < 0 {
			return nil, fmt.Errorf("host: invalid price %q", price)
		}
		total.Add(total, value)
	}
	return total, nil
}

// emitClosedFromLedger rebuilds the closed/refund facts from the persisted
// ledger state, making a retried close command idempotent.
func (p *BuyerPorts) emitClosedFromLedger(command scheduler.Command, poolRecord ledger.Pool) error {
	transaction, ok := p.Task.Ledger.Transaction(poolRecord.RecoveryTxID)
	if !ok {
		return p.closeUnknown(command, errors.New("host: closed pool has no close transaction"))
	}
	raw, err := hex.DecodeString(transaction.RawHex)
	if err != nil {
		return p.closeUnknown(command, err)
	}
	parsed, err := tx.NewTransactionFromBytes(raw)
	if err != nil || len(parsed.Inputs) != 1 {
		return p.closeUnknown(command, err)
	}
	var outputs uint64
	for _, output := range parsed.Outputs {
		outputs += output.Satoshis
	}
	if outputs > poolRecord.Amount || poolRecord.Committed > poolRecord.Amount-outputs {
		return p.closeUnknown(command, errors.New("host: persisted close violates the pool ledger"))
	}
	spent := poolRecord.Amount - outputs
	returned := poolRecord.Amount - spent - poolRecord.Committed
	if err := p.emit("closed-"+poolIDOrEmpty(command), scheduler.Event{
		Type:      "closed",
		PoolID:    poolIDOrEmpty(command),
		CommandID: command.CommandID,
		Returned:  new(big.Int).SetUint64(returned).String(),
		Spent:     new(big.Int).SetUint64(spent).String(),
	}); err != nil {
		return err
	}
	if err := p.emit("refund-"+poolIDOrEmpty(command), scheduler.Event{
		Type:   "refund-available",
		PoolID: poolIDOrEmpty(command),
	}); err != nil {
		return err
	}
	return p.settle(command.CommandID)
}
