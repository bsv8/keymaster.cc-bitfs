import { traceBitfs } from "./debug.js";
import { assertBitfsDeliveryCapacity } from "./sellerFundingPolicy.js";
import { findBitfsSellerRequestQuote, readBitfsRequestQuote } from "./requestQuote.js";
// Keymaster 自有的 BitFS 卖方状态机。
// SDK 只负责每一步的协议验证/签名；本文件负责进度、证据、I/O 与恢复。

import {
  completeSellerCloseArtifact,
  completeSellerPayment,
  buildRefundSubmission,
  inspectSellerDeliveryRequest,
  decodeContentRequest,
  decodeSignedContentRequest,
  inspectPoolArtifactReference,
  prepareSellerDelivery,
  prepareSellerPresign,
  refundTemplateLockTime,
  parsePaymentState,
  verifyAcceptedPayment,
  verifyBuyerCompletedCloseArtifact,
  verifySellerFunding,
  type SellerDeliveryEvidence,
  type SellerOpeningEvidence,
  type SellerPoolEvidence,
  type Signer,
  type SigningRequest,
} from "bitfs-protocol";
import { bitfsTxidHex } from "./txid.js";
import type { BitfsTransactionBroadcaster } from "./broadcast.js";
import type { BitfsSessionJournal, BitfsSessionRecord } from "./sessionJournal.js";
import type { BitfsSellerProtocolPort, BitfsSellerProtocolResult } from "./sellerSession.js";
import type { BitfsSellerContent } from "./ports.js";
import { bitfsWorkflowFacts } from "./sdk.js";
import { assertBitfsSellerRefundWindow } from "./poolLockTime.js";

/** Kind 5 验证后的应用可读视图。证据验证必须来自 BitFSProtocol，不得自行解释 CBOR。 */
export interface BitfsSellerContentResolution {
  /** PaymentAuthorizationID，32 字节小写 hex。 */
  authorizationIdHex: string;
  /** 按 Kind 5 授权 Hash 顺序读取并验证的 payload。 */
  payloads: Uint8Array[];
  /** 批次包含 Block 时提供的已验证 Seed 原文。 */
  seed?: Uint8Array;
}

/** 从 exact Kind 5 到本地内容的受限端口（统一内容请求：带授权走池校验，无授权走零额校验）。 */
export interface BitfsSellerContentResolver {
  /** 只有 SDK 能公开验证后 Hash 时才能为 true。 */
  readonly ready: boolean;
  resolve(input: {
    /** exact Kind 1。 */
    quoteRaw: Uint8Array;
    /** 当前池证据。 */
    pool?: SellerPoolEvidence;
    /** exact Kind 5。 */
    requestRaw: Uint8Array;
    /** 本会话绑定的 Seed Hash。 */
    seedHashHex: string;
    /**
     * 本次销售报价命中时持久化的宿主上下文（不透明稳定仓身份）。
     * 宿主须据此从报价同一来源读取内容，不得在交付时重新决定来源；
     * 旧会话缺省时由宿主按其兼容策略处理。
     */
    sellerContext?: string;
  }): Promise<BitfsSellerContentResolution>;
}

export interface BitfsSellerProtocolDeps {
  serialize?(id: string, run: () => Promise<void>): Promise<void>;
  onDelivered?(id: string): Promise<void>;
  onPaid?(id: string): void;
  /** 当前 Key 的受限签名器。 */
  signer: Signer;
  /** Keymaster 应用会话 journal。 */
  sessions: BitfsSessionJournal;
  /** 本地内容解析/读取端口。 */
  content: BitfsSellerContentResolver;
  trustedArbiter(publicKeyHex: string): Promise<boolean>;
  /** 先入 outbox 再广播的交易器。 */
  broadcaster: Pick<BitfsTransactionBroadcaster, "submit" | "resume" | "reconcile" | "retry">;
  /** 当前 owner 压缩公钥。 */
  ownerPublicKeyHex: string;
  /** 当前 Worker generation。 */
  generation(): number;
  /** 当前卖方运行实例；用于重启后显式接管旧 journal。 */
  runtimeInstanceId?(): string;
  /** 可信时钟。 */
  nowMs(): number;
  /** 明确区块高度；不可用本地估算。 */
  blockHeight(): Promise<number>;
  /** 新开池最低剩余区块设置；已保存 Kind 3 的重放不重验。 */
  minRefundDelayBlocks(): number;
  maxConcurrentSales?(): number;
  onPaymentTransaction?(input: { txid: string; rawTxHex: string }): void | Promise<void>;
}

/** 生产卖方端口；每条输出字节均在返回前已持久化。 */
export class BitfsSellerProtocol implements BitfsSellerProtocolPort {
  readonly ready: boolean;
  private readonly locks = new Map<string, Promise<void>>();
  private readonly poolStateCache = new Map<string, {
    pool: SellerPoolEvidence;
    paymentIds: Set<string>;
    paymentSequence: number;
    sellerAmountSatoshis: bigint;
  }>();
  private readonly kind7LookupCache = new Map<string, {
    seenNames: Set<string>;
    authorizationByBytesHex: Map<string, string>;
  }>();

  constructor(private readonly deps: BitfsSellerProtocolDeps) {
    this.ready = deps.content.ready;
  }

  async openSession(input: { sessionId: string; quoteBytes: Uint8Array; seedHashHex: string; counterpartyPublicKeyHex: string; sellerContext?: string }): Promise<void> {
    if (!this.ready) throw new Error("BitFS 卖方内容解析端口未就绪");
    if (input.sellerContext !== undefined && !/^[^\u0000-\u001f\u007f-\u009f]{1,128}$/u.test(input.sellerContext)) throw new Error("BitFS 卖方命中上下文不合法");
    if (!(input.quoteBytes instanceof Uint8Array) || input.quoteBytes.byteLength === 0) throw new Error("BitFS 卖方报价证据不能为空");
    const counterpartyPublicKeyHex = normalizePublicKey(input.counterpartyPublicKeyHex);
    const seedHashHex = normalizeHash(input.seedHashHex);
    await this.serial(input.sessionId, async () => {
      let record = await this.deps.sessions.get(input.sessionId);
      const generation = this.deps.generation();
      const runtimeInstanceId = this.deps.runtimeInstanceId?.();
      if (!record) {
        record = await this.deps.sessions.create({
          sessionId: input.sessionId,
          role: "seller",
          ownerPublicKeyHex: this.deps.ownerPublicKeyHex,
          counterpartyPublicKeyHex,
          seedHashHex,
          generation,
          ...(runtimeInstanceId === undefined ? {} : { runtimeInstanceId }),
          ...(input.sellerContext === undefined ? {} : { sellerContext: input.sellerContext }),
          phase: "quoted",
        }, this.deps.nowMs());
      } else {
        if (record.role !== "seller"
          || record.ownerPublicKeyHex !== this.deps.ownerPublicKeyHex
          || record.counterpartyPublicKeyHex !== counterpartyPublicKeyHex
          || record.seedHashHex !== seedHashHex) {
          throw new Error("BitFS 卖方恢复会话身份已变化");
        }
        const savedQuote = await this.deps.sessions.getEvidence(input.sessionId, "kind1-quote");
        if (savedQuote && !equalBytes(savedQuote, input.quoteBytes)) throw new Error("BitFS 卖方恢复会话已绑定另一条报价");
        if (input.sellerContext !== undefined && record.sellerContext !== undefined && input.sellerContext !== record.sellerContext) {
          throw new Error("BitFS 卖方恢复会话已绑定另一命中上下文");
        }
        if (record.generation > generation) throw new Error("BitFS 卖方恢复会话 generation 新于当前运行态");
        const adoptContext = record.sellerContext === undefined && input.sellerContext !== undefined;
        if (record.generation !== generation || adoptContext || (runtimeInstanceId !== undefined && record.runtimeInstanceId !== runtimeInstanceId)) {
          record = await this.deps.sessions.update(input.sessionId, record.revision, {
            generation,
            ...(runtimeInstanceId === undefined ? {} : { runtimeInstanceId }),
            ...(adoptContext ? { sellerContext: input.sellerContext } : {}),
          }, this.deps.nowMs());
        }
      }
      this.assertCurrent(record);
      if (!record.evidence.includes("kind1-quote")) {
        record = await this.deps.sessions.putEvidence(input.sessionId, record.revision, "kind1-quote", input.quoteBytes, this.deps.nowMs());
      }
      const savedQuote = await this.deps.sessions.getEvidence(input.sessionId, "kind1-quote");
      if (!savedQuote || !equalBytes(savedQuote, input.quoteBytes)) throw new Error("BitFS 卖方报价证据回读失败");
    });
  }

  async onFrameSent(sessionId: string, frame: Uint8Array): Promise<void> {
    let reference: ReturnType<typeof inspectPoolArtifactReference>;
    try {
      reference = inspectPoolArtifactReference(frame);
    } catch {
      return; // 无池引用帧不触发交付回调
    }
    if (reference.paymentAuthorizationID) await this.deps.onDelivered?.(await this.routePool(sessionId, frame));
  }

  async onFrame(input: { sessionId: string; kind: import("bitfs-protocol").WireKind; bytes: Uint8Array }): Promise<BitfsSellerProtocolResult> {
    let result: BitfsSellerProtocolResult = { type: "none" };
    if (input.kind === 2) {
      // 各连接可同时到达；开池容量检查与预签必须跨连接串行。
      await this.serial("seller-opening-capacity", async () => { result = await this.onFrameNow(input); });
      return result;
    }
    return this.onFrameNow(input);
  }

  private async onFrameNow(input: { sessionId: string; kind: import("bitfs-protocol").WireKind; bytes: Uint8Array }): Promise<BitfsSellerProtocolResult> {
    // 统一 Kind 5 无授权（零额）请求绑定报价会话本身，不经 routePool 路由；
    // 带授权请求（含历史布局）仍走池路由。无池会话同样须先接管旧报价会话的
    // generation/runtime，再处理请求。
    let poolLessKind5 = false;
    if (input.kind === 5) {
      try {
        const unified = decodeContentRequest(decodeSignedContentRequest(input.bytes).paymentAuthorizationCBOR);
        poolLessKind5 = !unified.paymentAuthorization && !unified.legacy;
      } catch { poolLessKind5 = false; }
    }
    if (poolLessKind5) {
      const connection = await this.requiredRecord(input.sessionId);
      traceBitfs("seller.poolLess.enter", () => ({
        sessionId: connection.sessionId, phase: connection.phase, role: connection.role,
        generation: connection.generation, currentGeneration: this.deps.generation(),
        runtimeMatches: connection.runtimeInstanceId === this.deps.runtimeInstanceId?.(),
        hasSellerContext: connection.sellerContext !== undefined,
      }));
      if (connection.generation !== this.deps.generation()
        || connection.runtimeInstanceId !== this.deps.runtimeInstanceId?.()) {
        await this.openSession({ sessionId: connection.sessionId,
          quoteBytes: await this.requiredEvidence(connection.sessionId, "kind1-quote"),
          seedHashHex: connection.seedHashHex,
          counterpartyPublicKeyHex: connection.counterpartyPublicKeyHex,
          ...(connection.sellerContext === undefined ? {} : { sellerContext: connection.sellerContext }) });
        traceBitfs("seller.poolLess.adopted", () => ({ sessionId: connection.sessionId }));
      }
    } else {
      input = { ...input, sessionId: await this.routePool(input.sessionId, input.bytes) };
    }
    let result: BitfsSellerProtocolResult = { type: "none" };
    await this.serial(input.sessionId, async () => {
      const record = await this.requiredRecord(input.sessionId);
      if (input.kind === 2 && ["closed", "failed"].includes(record.phase)) {
        result = { type: "close", reason: "pool_closed" }; return;
      }
      result = await this.handle(input);
      if ((await this.deps.sessions.get(input.sessionId))?.phase === "paid") this.deps.onPaid?.(input.sessionId);
    });
    return result;
  }

  /** 连接只证明交易对手身份；每帧按自身池/授权引用恢复，不固定到“最近一个池”。 */
  private async routePool(connectionId: string, raw: Uint8Array): Promise<string> {
    const connection = await this.requiredRecord(connectionId);
    this.assertCurrent(connection);
    const ref = inspectPoolArtifactReference(raw);
    const matches: BitfsSessionRecord[] = [];
    for (const record of await this.deps.sessions.list()) {
      if (record.role !== "seller" || record.ownerPublicKeyHex !== connection.ownerPublicKeyHex
        || record.counterpartyPublicKeyHex !== connection.counterpartyPublicKeyHex) continue;
      if (ref.paymentAuthorizationID && !ref.refundTemplateTxID) {
        if (await this.deps.sessions.getEvidence(record.sessionId, `kind5-content-request-${toHex(ref.paymentAuthorizationID)}`)) matches.push(record);
      } else if (ref.refundTemplateTxID) {
        const request = await this.deps.sessions.getEvidence(record.sessionId, "kind2-opening-request");
        if (request && equalBytes(inspectPoolArtifactReference(request).refundTemplateTxID!, ref.refundTemplateTxID)) matches.push(record);
      }
    }
    if (matches.length > 1) throw new Error("BitFS 卖方池引用存在多个历史责任归属");
    let record = matches[0];
    if (!record) {
      if (!ref.buyerPublicKey || !ref.sellerPublicKey || !ref.refundTemplateTxID) throw new Error("BitFS 卖方找不到报文对应的池证据");
      if (toHex(ref.buyerPublicKey) !== connection.counterpartyPublicKeyHex || toHex(ref.sellerPublicKey) !== connection.ownerPublicKeyHex) {
        throw new Error("BitFS 开池角色与连接身份不一致");
      }
      const id = `seller-pool-${toHex(ref.refundTemplateTxID)}`;
      const quoteBytes = await this.requiredEvidence(connectionId, "kind1-quote");
      await this.openSession({ sessionId: id, quoteBytes, seedHashHex: connection.seedHashHex,
        counterpartyPublicKeyHex: connection.counterpartyPublicKeyHex,
        ...(connection.sellerContext === undefined ? {} : { sellerContext: connection.sellerContext }) });
      record = await this.requiredRecord(id);
    } else if (record.generation !== this.deps.generation() || record.runtimeInstanceId !== this.deps.runtimeInstanceId?.()) {
      // 重启显式接管原日志；只更新运行代际，不重建或迁移 exact 历史。
      await this.openSession({ sessionId: record.sessionId, quoteBytes: await this.requiredEvidence(record.sessionId, "kind1-quote"),
        seedHashHex: record.seedHashHex, counterpartyPublicKeyHex: record.counterpartyPublicKeyHex });
    }
    return record.sessionId;
  }

  private async handle(input: { sessionId: string; kind: import("bitfs-protocol").WireKind; bytes: Uint8Array }): Promise<BitfsSellerProtocolResult> {
    let record = await this.requiredRecord(input.sessionId);
    this.assertCurrent(record);
    if (record.evidence.includes("kind8-arbitration-request")) return { type: "close", reason: "arbitration_pending" };
    if (input.kind === 2) {
      const savedKind2 = await this.deps.sessions.getEvidence(record.sessionId, "kind2-opening-request");
      const savedKind3 = await this.deps.sessions.getEvidence(record.sessionId, "kind3-opening-response");
      if (savedKind2 && savedKind3) {
        if (!equalBytes(savedKind2, input.bytes)) return { type: "close", reason: "state_conflict" };
        // 新 DataChannel 只重放已保存的预签；绝不为旧池重新签出第二个 Kind 3。
        return { type: "send", frames: [savedKind3] };
      }
      if (record.phase !== "quoted" && record.phase !== "opening-presigned") return { type: "close", reason: "state_conflict" };
      if (!savedKind2 && this.deps.maxConcurrentSales) {
        const active = (await this.deps.sessions.list()).filter(item => item.role === "seller"
          && item.ownerPublicKeyHex === record.ownerPublicKeyHex && item.evidence.includes("kind2-opening-request")
          && !["closed", "failed", "arbitration-prepared", "arbitration-payment-unknown"].includes(item.phase));
        const limit = this.deps.maxConcurrentSales();
        let occupied = active.length;
        // The buyer may have observed a settlement after the seller returned Kind 13.
        // Reconcile its exact close txid before rejecting a new pool for the same buyer.
        for (const item of active) {
          if (occupied < limit) break;
          if (item.phase !== "close-unknown" || item.counterpartyPublicKeyHex !== record.counterpartyPublicKeyHex) continue;
          await this.serial(item.sessionId, async () => {
            const closing = await this.requiredRecord(item.sessionId);
            if (closing.phase === "closed") { occupied--; return; }
            if (closing.phase !== "close-unknown" || !closing.pendingTxid) return;
            const outcome = await this.deps.broadcaster.reconcile(closing.pendingTxid);
            this.assertCurrent(record);
            if (outcome.status === "confirmed") {
              await this.deps.sessions.update(closing.sessionId, closing.revision, { phase: "closed", pendingTxid: undefined }, this.deps.nowMs());
              occupied--;
            }
          });
        }
        if (occupied >= limit) return { type: "close", reason: "seller_capacity" };
      }
      record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, "kind2-opening-request", input.bytes, this.deps.nowMs());
      // SDK 先验证 Kind 2 模板、角色和买方签名，再进入钱包签名门禁。
      // 使用 SDK 的已验证交易原文检查高度锁，不在应用中解释 CBOR。
      let presignFailure: unknown;
      const presignSigner: Signer = {
        publicKey: () => this.deps.signer.publicKey(),
        sign: async (request, signal) => {
          try {
            if (request.purpose !== "transaction" || !request.transactionRaw || !request.openingRequestRaw
              || !equalBytes(request.openingRequestRaw, input.bytes)) throw new Error("BitFS 卖方退款预签缺少已验证开池证据");
            const height = await this.deps.blockHeight();
            this.assertCurrent(record);
            assertBitfsSellerRefundWindow(refundTemplateLockTime(request.transactionRaw), height, this.deps.minRefundDelayBlocks());
            // 开池只验证池合同、角色签名和退款窗口，不以任何文件最低价
            // 或仲裁计件费用准入；实际交付前才按该次授权验证完整容量。
            this.assertCurrent(record);
            return await this.deps.signer.sign(request, signal);
          } catch (error) { presignFailure = error; throw error; }
        },
      };
      const prepared = await prepareSellerPresign(input.bytes, presignSigner).catch(error => { throw presignFailure ?? error; });
      record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, "kind3-opening-response", prepared.outbound.bytes(), this.deps.nowMs());
      await this.deps.sessions.update(record.sessionId, record.revision, { phase: "opening-presigned" }, this.deps.nowMs());
      return { type: "send", frames: [prepared.outbound.bytes()] };
    }
    if (input.kind === 4) {
      if (record.phase !== "opening-presigned" && record.phase !== "funded") return { type: "close", reason: "state_conflict" };
      if (record.phase === "funded") return { type: "none" };
      const opening = await this.openingEvidence(record.sessionId);
      const funded = await verifySellerFunding(input.bytes, opening);
      record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, "kind4-funding-delivery", input.bytes, this.deps.nowMs());
      record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, "funding-transaction", funded.fundingTransactionRaw, this.deps.nowMs());
      await this.deps.sessions.update(record.sessionId, record.revision, { phase: "funded" }, this.deps.nowMs());
      return { type: "none" };
    }
    if (input.kind === 5) {
      // 重连或发送结果未知时，买方会重放同一 Kind 5。匹配到持久化请求时，
      // 不重新解析库存或准备另一份交付，直接重发第一次已保存的 Kind 6。
      for (const name of record.evidence.filter((item) => item.startsWith("kind5-content-request-"))) {
        const savedRequest = await this.deps.sessions.getEvidence(record.sessionId, name);
        if (!savedRequest || !equalBytes(savedRequest, input.bytes)) continue;
        const authorizationId = name.slice("kind5-content-request-".length);
        const deliveryName = `kind6-content-delivery-${authorizationId}` as const;
        const savedDelivery = await this.deps.sessions.getEvidence(record.sessionId, deliveryName);
        if (savedDelivery) return { type: "send", frames: [savedDelivery] };
        break;
      }
      // 统一零额路径：无付款授权的请求在报价会话上直接验签、取内容、签署 Kind 6；
      // 不要求 funded 阶段、不读池证据、不查仲裁容量。金额由协议按实际清单判定。
      {
        const unifiedKind5 = decodeContentRequest(decodeSignedContentRequest(input.bytes).paymentAuthorizationCBOR);
        if (!unifiedKind5.paymentAuthorization && !unifiedKind5.legacy) {
          const selectedQuote = await findBitfsSellerRequestQuote(this.deps.sessions, record, input.bytes);
          const quoteRaw = selectedQuote.raw;
          const content = await this.deps.content.resolve({ quoteRaw, requestRaw: input.bytes, seedHashHex: selectedQuote.seedHashHex,
            ...(selectedQuote.sellerContext === undefined ? {} : { sellerContext: selectedQuote.sellerContext }) });
          assertHash(content.authorizationIdHex);
          const requestName = `kind5-content-request-${content.authorizationIdHex}` as const;
          const deliveryName = `kind6-content-delivery-${content.authorizationIdHex}` as const;
          if (record.evidence.includes(deliveryName)) return { type: "send", frames: [await this.requiredEvidence(record.sessionId, deliveryName)] };
          record = await this.deps.sessions.putEvidence(record.sessionId, record.revision,
            `kind1-request-quote-${content.authorizationIdHex}`, quoteRaw, this.deps.nowMs());
          record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, requestName, input.bytes, this.deps.nowMs());
          const prepared = await prepareSellerDelivery(bitfsWorkflowFacts(this.deps.nowMs()), {
            quoteRaw,
            requestRaw: input.bytes,
            contentPayloads: content.payloads,
            ...(content.seed === undefined ? {} : { seed: content.seed }),
          }, this.deps.signer);
          record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, deliveryName, prepared.outbound.bytes(), this.deps.nowMs());
          await this.deps.sessions.update(record.sessionId, record.revision, {
            pendingAuthorizationId: content.authorizationIdHex,
          }, this.deps.nowMs());
          return { type: "send", frames: [prepared.outbound.bytes()] };
        }
      }
      if (record.phase !== "funded" && record.phase !== "paid") return { type: "close", reason: "state_conflict" };
      const selectedQuote = await findBitfsSellerRequestQuote(this.deps.sessions, record, input.bytes);
      const quoteRaw = selectedQuote.raw;
      const pool = await this.poolEvidence(record);
      const summary = await inspectSellerDeliveryRequest(await this.facts(), { quoteRaw, pool, requestRaw: input.bytes });
      if (!await this.deps.trustedArbiter(toHex(pool.opening.arbiterPublicKey))) throw new Error("费用池仲裁方未配置可信服务");
      await assertBitfsDeliveryCapacity(pool, summary);
      this.assertCurrent(record);
      record = await this.deps.sessions.putEvidence(record.sessionId, record.revision,
        `kind1-request-quote-${toHex(summary.contentRequestId)}`, quoteRaw, this.deps.nowMs());
      const content = await this.deps.content.resolve({ quoteRaw, pool, requestRaw: input.bytes, seedHashHex: selectedQuote.seedHashHex,
        ...(selectedQuote.sellerContext === undefined ? {} : { sellerContext: selectedQuote.sellerContext }) });
      assertHash(content.authorizationIdHex);
      const requestName = `kind5-content-request-${content.authorizationIdHex}` as const;
      const deliveryName = `kind6-content-delivery-${content.authorizationIdHex}` as const;
      if (record.evidence.includes(deliveryName)) return { type: "send", frames: [await this.requiredEvidence(record.sessionId, deliveryName)] };
      record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, requestName, input.bytes, this.deps.nowMs());
      const prepared = await prepareSellerDelivery(await this.facts(), {
        quoteRaw,
        pool,
        requestRaw: input.bytes,
        contentPayloads: content.payloads,
        ...(content.seed === undefined ? {} : { seed: content.seed }),
      }, this.deps.signer);
      record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, deliveryName, prepared.outbound.bytes(), this.deps.nowMs());
      await this.deps.sessions.update(record.sessionId, record.revision, {
        phase: "delivery-prepared",
        pendingAuthorizationId: content.authorizationIdHex,
      }, this.deps.nowMs());
      return { type: "send", frames: [prepared.outbound.bytes()] };
    }
    if (input.kind === 7) {
      const duplicateAuthorizationId = await this.findSavedKind7Authorization(record, input.bytes);
      if (duplicateAuthorizationId && record.evidence.includes(`latest-payment-transaction-${duplicateAuthorizationId}`)) {
        return { type: "none" };
      }
      if (record.phase !== "delivery-prepared" && record.phase !== "payment-signing"
        && record.phase !== "payment-unknown" && record.phase !== "paid") return { type: "close", reason: "state_conflict" };
      const unpaidAuthorizationIds = record.evidence
        .filter((name) => name.startsWith("kind6-content-delivery-"))
        .map((name) => name.slice("kind6-content-delivery-".length))
        .filter((id) => !record.evidence.includes(`latest-payment-transaction-${id}`));
      const authorizationIdHex = record.pendingAuthorizationId
        ?? (unpaidAuthorizationIds.length === 1 ? unpaidAuthorizationIds[0] : undefined);
      if (!authorizationIdHex || !unpaidAuthorizationIds.includes(authorizationIdHex)) {
        return { type: "close", reason: "state_conflict" };
      }
      const requestName = `kind5-content-request-${authorizationIdHex}` as const;
      const deliveryName = `kind6-content-delivery-${authorizationIdHex}` as const;
      const paymentName = `kind7-payment-update-${authorizationIdHex}` as const;
      const transactionName = `latest-payment-transaction-${authorizationIdHex}` as const;
      const requestRaw = await this.requiredEvidence(record.sessionId, requestName);
      const deliveryRaw = await this.requiredEvidence(record.sessionId, deliveryName);
      const quoteRaw = await readBitfsRequestQuote(this.deps.sessions, record.sessionId, authorizationIdHex);
      const delivery: SellerDeliveryEvidence = { rawKind1: quoteRaw, rawKind5: requestRaw, rawKind6: deliveryRaw };
      const priorPayment = record.evidence.includes(paymentName)
        ? await this.requiredEvidence(record.sessionId, paymentName)
        : undefined;
      if (priorPayment && !equalBytes(priorPayment, input.bytes)) return { type: "close", reason: "state_conflict" };
      if (record.evidence.includes(transactionName)) {
        // 池内累计付款是离线状态；重复 Kind 7 只复用已保存的双签交易。
        if (record.phase !== "paid") {
          await this.deps.sessions.update(record.sessionId, record.revision, {
            phase: "paid", pendingTxid: undefined, pendingAuthorizationId: undefined,
          }, this.deps.nowMs());
        }
        return { type: "none" };
      }

      // Kind 7 与 payment-signing 状态在调用协议签名步骤前先持久化。
      // Signer 还会把签名摘要和返回签名分开落盘，以便重启后复用同一签名。
      const prepared = await persistSellerKind7BeforeSigning({
        sessions: this.deps.sessions,
        record,
        authorizationIdHex,
        kind7Bytes: input.bytes,
        signer: this.deps.signer,
        nowMs: this.deps.nowMs(),
      });
      record = prepared.record;
      const completed = await completeSellerPayment(await this.facts(), {
        pool: await this.poolEvidence(record), delivery, requestRaw, updateRaw: input.bytes,
      }, prepared.signer);
      record = await this.requiredRecord(record.sessionId);
      record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, transactionName, completed.rawTransaction, this.deps.nowMs());
      const txid = bitfsTxidHex(completed.rawTransaction);
      await this.deps.onPaymentTransaction?.({ txid, rawTxHex: toHex(completed.rawTransaction) });
      await this.deps.sessions.update(record.sessionId, record.revision, {
        phase: "paid", pendingTxid: undefined, pendingAuthorizationId: undefined,
      }, this.deps.nowMs());
      return { type: "none" };
    }
    if (input.kind === 12) {
      // After a crash the accepted payment may be saved ahead of its seller
      // signature. Complete that exact payment before verifying the close.
      if (record.phase === "payment-signing" && record.pendingAuthorizationId) {
        const saved = await this.deps.sessions.getEvidence(record.sessionId, `kind7-payment-update-${record.pendingAuthorizationId}`);
        if (saved) {
          const replay = await this.handle({ sessionId: record.sessionId, kind: 7, bytes: saved });
          if (replay.type === "close") return replay;
          record = await this.requiredRecord(record.sessionId);
        }
      }
      const requestName = "kind12-close-request" as const;
      const responseName = "kind13-close-response" as const;
      const existingRequest = await this.deps.sessions.getEvidence(record.sessionId, requestName);
      if (existingRequest && !equalBytes(existingRequest, input.bytes)) return { type: "close", reason: "state_conflict" };
      if (!existingRequest && await this.deps.sessions.getEvidence(record.sessionId, responseName)) {
        throw new Error("BitFS 卖方会话保存了 Kind 13，但缺少对应 Kind 12 请求");
      }
      if (existingRequest && !record.evidence.includes(requestName)) {
        record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, requestName, existingRequest, this.deps.nowMs());
      }
      const existingResponse = await this.deps.sessions.getEvidence(record.sessionId, responseName);
      if (existingResponse) {
        if (!record.evidence.includes(responseName)) {
          record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, responseName, existingResponse, this.deps.nowMs());
        }
        // Kind 13 可能已落盘，但进程在保存完整交易或 pendingTxid 前崩溃。
        // 用同一份 Kind 13 重建交易并走 outbox.resume；该路径只会广播原始字节或按 txid 对账。
        const pool = await this.poolEvidence(record);
        const closeTransaction = await this.verifyCloseForPool(pool, existingResponse, existingRequest!);
        const savedClose = await this.deps.sessions.getEvidence(record.sessionId, "close-transaction");
        if (savedClose && !equalBytes(savedClose, closeTransaction)) throw new Error("同一 Kind 13 对应不同的 BitFS 关池交易");
        if (!record.evidence.includes("close-transaction")) {
          record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, "close-transaction", closeTransaction, this.deps.nowMs());
        }
        const txid = bitfsTxidHex(closeTransaction);
        if (record.phase !== "closed" && (record.phase !== "close-unknown" || record.pendingTxid !== txid)) {
          record = await this.deps.sessions.update(record.sessionId, record.revision, { phase: "close-unknown", pendingTxid: txid }, this.deps.nowMs());
        }
        if (record.phase !== "closed") {
          let outcome = await this.deps.broadcaster.resume(closeTransaction, "pool");
          if (outcome.status === "result-unknown" && outcome.retryable) {
            // 节点明确查不到时只重放相同双签交易，不重新构造或签名。
            outcome = await this.deps.broadcaster.retry(txid);
          }
          if (outcome.status === "confirmed") {
            await this.deps.sessions.update(record.sessionId, record.revision, { phase: "closed", pendingTxid: undefined }, this.deps.nowMs());
          }
        }
        return { type: "send", frames: [existingResponse] };
      }
      if (record.phase !== "funded" && record.phase !== "delivery-prepared" && record.phase !== "paid" && record.phase !== "payment-unknown" && record.phase !== "close-unknown") {
        return { type: "close", reason: "state_conflict" };
      }
      if (!existingRequest) {
        record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, requestName, input.bytes, this.deps.nowMs());
      }
      const pool = await this.poolEvidence(record);
      const prepared = await persistSellerCloseBeforeSigning({
        sessions: this.deps.sessions,
        record,
        requestBytes: input.bytes,
        signer: this.deps.signer,
        nowMs: this.deps.nowMs(),
        assertCurrent: () => this.assertCurrent(record),
      });
      record = prepared.record;
      const response = await completeSellerCloseArtifact(await this.facts(), { pool, requestRaw: input.bytes }, prepared.signer);
      record = await this.requiredRecord(record.sessionId);
      record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, responseName, response.bytes(), this.deps.nowMs());
      const closeTransaction = await this.verifyCloseForPool(pool, response.bytes(), input.bytes);
      const savedClose = await this.deps.sessions.getEvidence(record.sessionId, "close-transaction");
      if (savedClose && !equalBytes(savedClose, closeTransaction)) throw new Error("同一 Kind 13 对应不同的 BitFS 关池交易");
      if (!record.evidence.includes("close-transaction")) {
        record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, "close-transaction", closeTransaction, this.deps.nowMs());
      }
      const txid = bitfsTxidHex(closeTransaction);
      record = await this.deps.sessions.update(record.sessionId, record.revision, { phase: "close-unknown", pendingTxid: txid }, this.deps.nowMs());
      let outcome = await this.deps.broadcaster.submit(closeTransaction, "pool");
      if (outcome.status === "result-unknown") outcome = await this.deps.broadcaster.reconcile(txid);
      if (outcome.status === "result-unknown" && outcome.retryable) outcome = await this.deps.broadcaster.retry(txid);
      if (outcome.status === "confirmed") {
        await this.deps.sessions.update(record.sessionId, record.revision, { phase: "closed", pendingTxid: undefined }, this.deps.nowMs());
      }
      return { type: "send", frames: [response.bytes()] };
    }
    return { type: "close", reason: "unexpected_kind" };
  }

  private async verifyCloseForPool(pool: SellerPoolEvidence, responseRaw: Uint8Array, requestRaw: Uint8Array): Promise<Uint8Array> {
    const closeTransaction = await verifyBuyerCompletedCloseArtifact({ pool, responseRaw, requestRaw });
    const previousRaw = pool.latestPaymentRawTx ?? await buildRefundSubmission(pool.opening);
    const previous = await parsePaymentState(previousRaw, pool.opening);
    const close = await parsePaymentState(closeTransaction, pool.opening);
    if (close.sellerAmountSatoshis < previous.sellerAmountSatoshis) {
      throw new Error("BitFS 卖方关池金额低于最新已签付款");
    }
    return closeTransaction;
  }

  private async poolEvidence(record: BitfsSessionRecord): Promise<SellerPoolEvidence> {
    const paymentIds = record.evidence
      .filter((name) => name.startsWith("latest-payment-transaction-"))
      .map((name) => name.slice("latest-payment-transaction-".length));
    const paymentIdSet = new Set(paymentIds);
    const cached = this.poolStateCache.get(record.sessionId);
    if (cached && cached.paymentIds.size <= paymentIds.length
      && [...cached.paymentIds].every((id) => paymentIdSet.has(id))) {
      const newIds = paymentIds.filter((id) => !cached.paymentIds.has(id));
      if (newIds.length === 0) return cached.pool;
      if (newIds.length === 1) {
        const authorizationIdHex = newIds[0]!;
        if (!/^[0-9a-f]{64}$/u.test(authorizationIdHex)) throw new Error("BitFS 卖方付款授权编号无效");
        const rawTransaction = await this.requiredEvidence(record.sessionId, `latest-payment-transaction-${authorizationIdHex}`);
        const state = await parsePaymentState(rawTransaction, cached.pool.opening);
        await verifyAcceptedPayment(state, cached.pool.opening);
        if (state.paymentSequence !== cached.paymentSequence + 1
          || state.sellerAmountSatoshis < cached.sellerAmountSatoshis) {
          throw new Error("BitFS 卖方付款日志序号不连续或累计金额倒退");
        }
        cached.pool = { ...cached.pool, latestPaymentRawTx: rawTransaction };
        cached.paymentIds.add(authorizationIdHex);
        cached.paymentSequence = state.paymentSequence;
        cached.sellerAmountSatoshis = state.sellerAmountSatoshis;
        return cached.pool;
      }
    }
    const funded = await verifySellerFunding(await this.requiredEvidence(record.sessionId, "kind4-funding-delivery"), await this.openingEvidence(record.sessionId));
    const initialRaw = await buildRefundSubmission(funded.pool.opening);
    const initial = await parsePaymentState(initialRaw, funded.pool.opening);
    await verifyAcceptedPayment(initial, funded.pool.opening);
    const states: Array<{ sequence: number; amount: bigint; rawTransaction: Uint8Array }> = [];
    for (const name of record.evidence.filter((item) => item.startsWith("latest-payment-transaction-"))) {
      const candidate = await this.requiredEvidence(record.sessionId, name);
      const state = await parsePaymentState(candidate, funded.pool.opening);
      await verifyAcceptedPayment(state, funded.pool.opening);
      if (state.paymentSequence === 0xffff_ffff) throw new Error("BitFS 卖方付款日志包含最终关池状态");
      states.push({ sequence: state.paymentSequence, amount: state.sellerAmountSatoshis, rawTransaction: candidate });
    }
    states.sort((left, right) => left.sequence - right.sequence);
    let expectedSequence = initial.paymentSequence + 1;
    let previousAmount = initial.sellerAmountSatoshis;
    let latestPaymentRaw: Uint8Array | undefined;
    for (const state of states) {
      if (state.sequence !== expectedSequence || state.amount < previousAmount) {
        throw new Error("BitFS 卖方付款日志序号不连续或累计金额倒退");
      }
      latestPaymentRaw = state.rawTransaction;
      expectedSequence += 1;
      previousAmount = state.amount;
    }
    const pool = latestPaymentRaw === undefined ? funded.pool : { ...funded.pool, latestPaymentRawTx: latestPaymentRaw };
    this.poolStateCache.set(record.sessionId, {
      pool,
      paymentIds: new Set(paymentIds),
      paymentSequence: expectedSequence - 1,
      sellerAmountSatoshis: previousAmount,
    });
    return pool;
  }

  private async findSavedKind7Authorization(record: BitfsSessionRecord, rawKind7: Uint8Array): Promise<string | undefined> {
    let lookup = this.kind7LookupCache.get(record.sessionId);
    if (!lookup) {
      lookup = { seenNames: new Set(), authorizationByBytesHex: new Map() };
      this.kind7LookupCache.set(record.sessionId, lookup);
    }
    for (const name of record.evidence) {
      if (!name.startsWith("kind7-payment-update-") || lookup.seenNames.has(name)) continue;
      const saved = await this.requiredEvidence(record.sessionId, name);
      const authorizationId = name.slice("kind7-payment-update-".length);
      const key = toHex(saved);
      const prior = lookup.authorizationByBytesHex.get(key);
      if (prior && prior !== authorizationId) throw new Error("BitFS 卖方付款日志含有重复 Kind 7 对应不同授权");
      lookup.authorizationByBytesHex.set(key, authorizationId);
      lookup.seenNames.add(name);
    }
    return lookup.authorizationByBytesHex.get(toHex(rawKind7));
  }

  private async openingEvidence(sessionId: string): Promise<SellerOpeningEvidence> {
    return {
      rawKind2: await this.requiredEvidence(sessionId, "kind2-opening-request"),
      rawKind3: await this.requiredEvidence(sessionId, "kind3-opening-response"),
    };
  }

  private async facts() { return bitfsWorkflowFacts(this.deps.nowMs(), await this.deps.blockHeight()); }
  private async requiredRecord(sessionId: string): Promise<BitfsSessionRecord> { const value = await this.deps.sessions.get(sessionId); if (!value) throw new Error("BitFS 卖方会话不存在"); return value; }
  private async requiredEvidence(sessionId: string, name: import("./sessionJournal.js").BitfsEvidenceName): Promise<Uint8Array> { const value = await this.deps.sessions.getEvidence(sessionId, name); if (!value) throw new Error(`BitFS 卖方证据缺失: ${name}`); return value; }
  private assertCurrent(record: BitfsSessionRecord): void {
    const runtimeInstanceId = this.deps.runtimeInstanceId?.();
    if (record.role !== "seller"
      || record.generation !== this.deps.generation()
      || record.ownerPublicKeyHex !== this.deps.ownerPublicKeyHex
      || (runtimeInstanceId !== undefined && record.runtimeInstanceId !== runtimeInstanceId)) {
      throw new Error("BitFS 卖方会话 generation 已失效");
    }
  }
  private async serial(sessionId: string, action: () => Promise<void>): Promise<void> {
    if (this.deps.serialize) return this.deps.serialize(sessionId, action);
    const prior = this.locks.get(sessionId) ?? Promise.resolve();
    const next = prior.catch(() => undefined).then(action);
    this.locks.set(sessionId, next);
    try { await next; } finally { if (this.locks.get(sessionId) === next) this.locks.delete(sessionId); }
  }
}

/** 上游事实源不可用时使用的 fail-closed 内容端口。 */
export function createUnavailableBitfsSellerContentResolver(): BitfsSellerContentResolver {
  return { ready: false, async resolve() { throw new Error("BitFS 卖方缺少可用的链上事实或本地内容来源"); } };
}

/** Kind 12 和签名意图先落盘；重启后只重用已保存签名，不重复调用 Vault。 */
async function persistSellerCloseBeforeSigning(input: {
  /** 卖方会话与 exact 证据 journal。 */
  sessions: BitfsSessionJournal;
  /** 当前卖方会话记录。 */
  record: BitfsSessionRecord;
  /** 买方发来的 exact Kind 12。 */
  requestBytes: Uint8Array;
  /** 当前 Vault 的受限签名器。 */
  signer: Signer;
  /** 当前 UTC 毫秒。 */
  nowMs: number;
  /** 每次签名或持久化前检查当前 Worker 会话世代。 */
  assertCurrent(): void;
}): Promise<{ record: BitfsSessionRecord; signer: Signer }> {
  const requestName = "kind12-close-request" as const;
  const digestName = "kind12-close-sign-digest" as const;
  const signatureName = "kind12-close-signature" as const;
  let record = input.record;
  if (record.role !== "seller" || !["funded", "delivery-prepared", "paid", "payment-unknown", "close-unknown"].includes(record.phase)) {
    throw new Error("BitFS 卖方会话不在关池阶段");
  }
  const priorRequest = await input.sessions.getEvidence(record.sessionId, requestName);
  if (priorRequest && !equalBytes(priorRequest, input.requestBytes)) throw new Error("同一 BitFS 会话已绑定另一条 Kind 12 关池请求");
  if (!record.evidence.includes(requestName)) {
    record = await input.sessions.putEvidence(record.sessionId, record.revision, requestName, input.requestBytes, input.nowMs);
  }
  const persist = async (name: typeof digestName | typeof signatureName, bytes: Uint8Array): Promise<void> => {
    input.assertCurrent();
    const latest = await input.sessions.get(record.sessionId);
    if (!latest || latest.role !== "seller") throw new Error("BitFS 卖方关池签名会话不存在");
    const existing = await input.sessions.getEvidence(record.sessionId, name);
    if (existing && !equalBytes(existing, bytes)) throw new Error("BitFS 卖方关池签名恢复证据冲突");
    if (!latest.evidence.includes(name)) {
      record = await input.sessions.putEvidence(record.sessionId, latest.revision, name, bytes, input.nowMs);
    } else {
      record = latest;
    }
  };
  const guardedSigner: Signer = {
    publicKey: () => input.signer.publicKey().slice(),
    async sign(request: Readonly<import("bitfs-protocol").SigningRequest>, signal?: AbortSignal): Promise<Uint8Array> {
      input.assertCurrent();
      if (signal?.aborted) throw new DOMException("BitFS 卖方关池签名已取消", "AbortError");
      if (request.purpose !== "transaction" || request.wireKind !== 0 || request.digest.byteLength !== 32) {
        throw new TypeError("BitFS 卖方关池只允许签署一笔明确交易");
      }
      const savedDigest = await input.sessions.getEvidence(record.sessionId, digestName);
      const savedSignature = await input.sessions.getEvidence(record.sessionId, signatureName);
      if (savedDigest) {
        if (!equalBytes(savedDigest, request.digest)) throw new Error("BitFS 卖方关池恢复交易摘要不一致");
        await persist(digestName, savedDigest);
        if (!savedSignature) throw new Error("BitFS 卖方关池签名结果不确定；恢复路径禁止再次签名");
        await persist(signatureName, savedSignature);
        return savedSignature.slice();
      }
      if (savedSignature) throw new Error("BitFS 卖方关池签名缺少对应摘要");
      await persist(digestName, request.digest);
      input.assertCurrent();
      const signature = await input.signer.sign(request, signal);
      input.assertCurrent();
      await persist(signatureName, signature);
      return signature.slice();
    },
  };
  return { record, signer: guardedSigner };
}

/** 使用 BitFSProtocol 预检 Kind 5，再从当前 Owner 的 内容库按授权顺序取内容。 */
export function createBitfsLocalSellerContentResolver(input: {
  /** 当前 Owner 的本地内容来源。 */
  content: BitfsSellerContent;
  /** 调用时读取可信 UTC 毫秒；SDK 事实由此显式生成。 */
  nowMs(): number;
  /** 从节点查询的明确区块高度；不可用时解析保持失败关闭。 */
  blockHeight(): Promise<number>;
}): BitfsSellerContentResolver {
  return {
    ready: true,
    async resolve(request) {
      const seedHashHex = assertSeedHash(request.seedHashHex);
      const unified = decodeContentRequest(decodeSignedContentRequest(request.requestRaw).paymentAuthorizationCBOR);
      if (!unified.paymentAuthorization && !unified.legacy) {
        // 零额统一路径：读已验证 seed 供金额分类，协议独立判价（必须为零），再读正文块。
        const peekHashes = unified.contentHashes.map(toHex);
        const seedForInspect = peekHashes.some((hash) => hash !== seedHashHex)
          ? await input.content.readSeed(seedHashHex)
          : undefined;
        const summary = await inspectSellerDeliveryRequest(
          bitfsWorkflowFacts(input.nowMs()),
          { quoteRaw: request.quoteRaw, requestRaw: request.requestRaw, ...(seedForInspect === undefined ? {} : { seed: seedForInspect }) },
        );
        const hashes = summary.contentHashes.map(toHex);
        const blockHashes = hashes.filter((hash) => hash !== seedHashHex);
        const seed = seedForInspect ?? (hashes.includes(seedHashHex)
          ? await input.content.readSeed(seedHashHex)
          : undefined);
        const blocks = blockHashes.length > 0
          ? await input.content.readBlocks(seedHashHex, blockHashes)
          : new Map<string, Uint8Array>();
        const payloads = hashes.map((hash) => {
          if (hash === seedHashHex) {
            if (!seed) throw new Error("BitFS 内容请求 Seed，但本地没有可交付 Seed");
            return seed.slice();
          }
          const payload = blocks.get(hash);
          if (!payload) throw new Error(`BitFS 内容请求 Block 缺失：${hash}`);
          return payload.slice();
        });
        return {
          authorizationIdHex: toHex(summary.contentRequestId),
          payloads,
          ...(blockHashes.length === 0 || seed === undefined ? {} : { seed: seed.slice() }),
        };
      }
      const summary = await inspectSellerDeliveryRequest(
        bitfsWorkflowFacts(input.nowMs(), await input.blockHeight()),
        { quoteRaw: request.quoteRaw, ...(request.pool === undefined ? {} : { pool: request.pool }), requestRaw: request.requestRaw },
      );
      const hashes = summary.contentHashes.map(toHex);
      const requestsSeed = hashes.includes(seedHashHex);
      const blockHashes = hashes.filter((hash) => hash !== seedHashHex);
      const seed = requestsSeed || blockHashes.length > 0
        ? await input.content.readSeed(seedHashHex)
        : undefined;
      const blocks = blockHashes.length > 0
        ? await input.content.readBlocks(seedHashHex, blockHashes)
        : new Map<string, Uint8Array>();
      const payloads = hashes.map((hash) => {
        if (hash === seedHashHex) {
          if (!seed) throw new Error("BitFS 授权请求 Seed，但本地没有可交付 Seed");
          return seed.slice();
        }
        const payload = blocks.get(hash);
        if (!payload) throw new Error(`BitFS 授权 Block 缺失：${hash}`);
        return payload.slice();
      });
      return {
        authorizationIdHex: toHex(summary.contentRequestId),
        payloads,
        ...(blockHashes.length === 0 || seed === undefined ? {} : { seed: seed.slice() }),
      };
    },
  };
}

/** 在卖方签名前持久化 Kind 7；结果不明时恢复路径拒绝再次调用签名器。 */
export async function persistSellerKind7BeforeSigning(input: {
  /** 存储卖方会话与 exact 证据的 journal。 */
  sessions: BitfsSessionJournal;
  /** 当前 CAS 会话记录。 */
  record: BitfsSessionRecord;
  /** 对应 Kind 5 授权的稳定编号。 */
  authorizationIdHex: string;
  /** 买方发来的 exact Kind 7。 */
  kind7Bytes: Uint8Array;
  /** 卖方受限签名端口。 */
  signer: Signer;
  /** 显式当前时间。 */
  nowMs: number;
}): Promise<{ record: BitfsSessionRecord; signer: Signer }> {
  assertHash(input.authorizationIdHex);
  if (input.record.role !== "seller" || (input.record.phase !== "delivery-prepared" && input.record.phase !== "payment-signing")) {
    throw new Error("BitFS 会话不在收款准备阶段");
  }
  const suffix = input.authorizationIdHex;
  const requestName = `kind7-payment-update-${suffix}` as const;
  const digestName = `kind7-payment-sign-digest-${suffix}` as const;
  const signatureName = `kind7-payment-signature-${suffix}` as const;
  let record = input.record;
  const existingUpdate = await input.sessions.getEvidence(record.sessionId, requestName);
  if (existingUpdate && !equalBytes(existingUpdate, input.kind7Bytes)) throw new Error("BitFS 会话的 Kind 7 exact bytes 不一致");
  if (!record.evidence.includes(requestName)) {
    record = await input.sessions.putEvidence(record.sessionId, record.revision, requestName, input.kind7Bytes, input.nowMs);
  }
  if (record.phase === "delivery-prepared") {
    record = await input.sessions.update(record.sessionId, record.revision, { phase: "payment-signing" }, input.nowMs);
  }

  const persistEvidence = async (name: typeof digestName | typeof signatureName, bytes: Uint8Array): Promise<void> => {
    if (record.evidence.includes(name)) {
      const saved = await input.sessions.getEvidence(record.sessionId, name);
      if (!saved || !equalBytes(saved, bytes)) throw new Error("BitFS 签名恢复证据不一致");
      return;
    }
    // 对部分写入后崩溃的情况，putEvidence 会回读检查相同字节并补足索引。
    record = await input.sessions.putEvidence(record.sessionId, record.revision, name, bytes, input.nowMs);
  };
  const signer: Signer = {
    publicKey: () => input.signer.publicKey().slice(),
    async sign(request: Readonly<SigningRequest>, signal?: AbortSignal): Promise<Uint8Array> {
      if (request.purpose !== "transaction" || request.wireKind !== 0 || request.digest.byteLength !== 32) {
        throw new TypeError("BitFS 收款只允许一笔明确交易签名");
      }
      const savedDigest = await input.sessions.getEvidence(record.sessionId, digestName);
      const savedSignature = await input.sessions.getEvidence(record.sessionId, signatureName);
      if (savedDigest) {
        if (!equalBytes(savedDigest, request.digest)) throw new Error("BitFS 恢复交易签名摘要不一致");
        await persistEvidence(digestName, savedDigest);
        if (savedSignature) {
          await persistEvidence(signatureName, savedSignature);
          return savedSignature.slice();
        }
        // intent 已持久化但结果缺失时，无法判断崩溃发生在签名器调用前还是返回后。
        // 为遵守恢复期间绝不重签的约束，保持 fail-closed，等待显式人工处理。
        throw new Error("BitFS 收款签名结果不确定；恢复路径禁止再次调用签名器");
      }
      if (savedSignature) throw new Error("BitFS 签名持久化缺少对应摘要");
      // 首次签名前先保存签名意图。后续即使结果不明，也不会再次调用签名器。
      await persistEvidence(digestName, request.digest);
      const signatureBytes = await input.signer.sign(request, signal);
      await persistEvidence(signatureName, signatureBytes);
      return signatureBytes.slice();
    },
  };
  return { record, signer };
}

function assertHash(value: string): void { if (!/^[0-9a-f]{64}$/u.test(value)) throw new TypeError("PaymentAuthorizationID 不合法"); }
function assertSeedHash(value: string): string { if (!/^[0-9a-f]{64}$/u.test(value)) throw new TypeError("BitFS Seed Hash 不合法"); return value; }
function normalizePublicKey(value: string): string {
  const normalized = value.trim().toLowerCase();
  if (!/^(02|03)[0-9a-f]{64}$/u.test(normalized)) throw new TypeError("BitFS 卖方公钥无效");
  return normalized;
}
function normalizeHash(value: string): string {
  const normalized = value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/u.test(normalized)) throw new TypeError("BitFS Seed Hash 无效");
  return normalized;
}
function toHex(value: Uint8Array): string { return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join(""); }
function equalBytes(left: Uint8Array, right: Uint8Array): boolean { return left.byteLength === right.byteLength && left.every((value, index) => value === right[index]); }
