// BitFS 买方 DataChannel 会话：开池、按序取块、验货付款和最终入库。
//
// Worker 提供签名、链上查询、内容存储与 DataChannel 发送能力；本文件只用
// BitFSProtocol 纯步骤验证/签名，且每个对外 Artifact 都先写入会话证据再发送。

import {
  MAX_CONTENT_BATCH_ITEMS,
  acceptBuyerQuote,
  decodeContentRequest,
  decodeSignedContentRequest,
  inspectFileQuoteEvidence,
  verifyContentDelivery,
  completeBuyerOpening,
  inspectBuyerContentRequest,
  inspectBuyerPool,
  inspectPoolArtifactReference,
  parse,
  prepareBuyerCloseArtifact,
  prepareBuyerContentRequest,
  verifyBuyerCompletedCloseArtifact,
  preparePayment,
  type BuyerPoolEvidence,
  type Signer,
  type WireKind,
} from "bitfs-protocol";
import type { BitfsBuyerPurchasePhase, BitfsBuyerFunding, BitfsStore } from "./ports.js";
export type { BitfsBuyerPurchasePhase } from "./ports.js";
import type { BitfsBuyerDownloadPlan } from "./buyerDownloadPlan.js";
import type { BitfsSessionJournal, BitfsSessionRecord } from "./sessionJournal.js";
import { createJournaledBitfsBuyerSigner } from "./signerJournal.js";
import { readBitfsRequestQuote } from "./requestQuote.js";
import {
  assertBitfsBuyerCloseBinding,
  encodeBitfsBuyerCloseBinding,
  parseBitfsBuyerCloseBinding,
  readBitfsBuyerLocalPaymentState,
  type BitfsBuyerLocalPaymentState,
} from "./buyerPoolState.js";
import { bitfsWorkflowFacts } from "./sdk.js";
import { deriveBitfsPoolRefundLockHeight } from "./poolLockTime.js";
import { bitfsPoolSettlementFee } from "./poolBudget.js";
import { bitfsTxidHex } from "./txid.js";
import { traceBitfs } from "./debug.js";


const PURCHASE_MANIFEST_FORMAT = "keymaster.bitfs-purchase-manifest";

/** 报价验签后固定的文件入库信息；重启后不需要重新接受可能已过期的报价。 */
interface BitfsBuyerPurchaseManifest {
  /** 入库清单格式标识。 */
  format: typeof PURCHASE_MANIFEST_FORMAT;
  /** 入库清单版本号。 */
  version: 1 | 2;
  /** 与买方会话绑定的 Seed Hash。 */
  seedHashHex: string;
  /** 报价签名绑定的原文件字节数（展示信息，未知时为 "0"）；不得据此判断文件为空。 */
  fileSizeBytes: string;
  /** 报价给出的推荐文件名。 */
  recommendedFilename: string;
  /** 购买时固定的卖方多数票 MIME；旧日志缺失时使用通用类型。 */
  mediaType?: string;
}

/** 预检与实际购买必须保存同一份规范清单，避免重复写入不同 exact bytes。 */
export function encodeBitfsBuyerPurchaseManifest(manifest: Omit<BitfsBuyerPurchaseManifest, "format" | "version">): Uint8Array {
  return new TextEncoder().encode(`${JSON.stringify({ format: PURCHASE_MANIFEST_FORMAT, version: 2,
    seedHashHex: manifest.seedHashHex, fileSizeBytes: manifest.fileSizeBytes, recommendedFilename: manifest.recommendedFilename, mediaType: manifest.mediaType ?? "application/octet-stream" })}\n`);
}

/** 买方当前购买阶段，供 Worker 显示中文进度。 */


/** 买方购买进度摘要，不含协议原文、签名或交易原文。 */
export interface BitfsBuyerPurchaseProgress {
  /** 买方引用的报价会话编号。 */
  sessionId: string;
  /** 当前购买阶段。 */
  phase: BitfsBuyerPurchasePhase;
  /** 首次开池时锁入的最高预算，单位聪。 */
  openingAmountSatoshis: string;
  /** 已验收并暂存的不同文件块数量。 */
  verifiedBlockCount: number;
  /** 报价绑定的文件块总数。 */
  totalBlockCount: number | null;
  /** 当前阶段说明；失败时为中文错误信息。 */
  message: string | null;
}

/** 买方 WebRTC 数据通道；会话编号是 Worker 内部 transport ID。 */
export interface BitfsBuyerStream {
  /** 发送一条已持久化的 exact Artifact。 */
  send(frame: Uint8Array): Promise<void>;
}

export interface BitfsVerifiedDownload {
  sessionId: string;
  seedHashHex: string;
  manifest: BitfsBuyerPurchaseManifest;
  seedBytes: Uint8Array;
  blockHashes: readonly string[];
  readBlock(hash: string): Promise<Uint8Array>;
}

/** 买方协议会话的 Worker 依赖。 */
export interface BitfsBuyerProtocolDeps {
  serialize?(id: string, run: () => Promise<void>): Promise<void>;
  arbitrationServices?(): Promise<readonly { publicKeyHex: string; address: string; enabled?: boolean }[]>;
  /** 共用的买方需求、报价与开池任务。 */
  task: BitfsBuyerFunding;
  /** 保存买方会话与 exact Artifact 的本地 journal。 */
  sessions: BitfsSessionJournal;
  /** 当前 Vault 的受限买方签名器。 */
  signer: Signer;
  /** 已验收内容的下载暂存区。 */
  contentStore: BitfsStore;
  transportSignal?: AbortSignal;
  commitContent(content: BitfsVerifiedDownload): Promise<void>;
  /** 同 Seed 多卖家共用的唯一 Block 归属和逐池付款预算。 */
  downloadPlan: BitfsBuyerDownloadPlan;
  /** 已保存到同 Seed 下载计划的卖家优先策略。 */
  selectionPriority: "price" | "recent-speed";
  /** 新池退款等待区块数；当前池开池后不再重新计算。 */
  refundDelayBlocks: number;
  /** 下载计划更新后唤醒其他可接收内容的卖家池。 */
  onDownloadPlanChanged?(): void;
  /** 获取当前明确的链高度；无高度时拒绝使用高度锁事实。 */
  blockHeight(): Promise<number>;
  /** 当前 Worker 的可信 UTC 毫秒。 */
  nowMs(): number;
  /** 从调用者绑定的配置读取池内手续费率，单位聪/千字节。 */
  minerFeeRateSatoshisPerKilobyte: bigint;
  /** 每次异步边界前核对 owner、generation 和 Vault。 */
  assertCurrentContext(): void;
  onSignerError?(error: unknown): void | Promise<void>;
  /** 文件完成入库后通知 Worker 刷新卖方 Seed 索引。 */
  onContentCommitted?(seedHashHex: string): Promise<void> | void;
  /** 买方验证内容并保存已签付款后，记录可用于卖家排序的速度样本。 */
  onVerifiedDelivery?(input: {
    /** 买方会话编号。 */
    sessionId: string;
    /** 对应已验签 Kind 5 的付款授权编号。 */
    authorizationIdHex: string;
    /** 本次已验证文件 Block 的有效字节数，不含 Seed。 */
    effectiveBlockBytes: number;
    /** 从发送 Kind 5 到验收 Kind 6 的毫秒数。 */
    elapsedMs: number;
  }): Promise<void> | void;
  /** 内核驱动模式：内容请求由宿主按内核派发登记，协议不自行选择或领取下一批。 */
  dispatchMode?: boolean;
  /** 内核驱动模式：FundingTx 已观察且池可用于请求（等价内核 `opened`）。 */
  onPoolUsable?(input: { sessionId: string }): Promise<void> | void;
  /** 内核驱动模式：关池交易已观察且专款账本已回收；宿主据此向内核回灌 `closed`。 */
  onPoolClosed?(input: { sessionId: string }): Promise<void> | void;
  /** 内核驱动模式：一批 Kind 5/6/7 验收付款后上报可信交付事实（校验之后、付款已对清）。 */
  onDispatchedDelivery?(input: {
    sessionId: string;
    contentIds: string[];
    accepted: string[];
    paidSatoshis: string;
    /** 本次 accepted 中已验收正文实际字节，不含 Seed。 */
    acceptedBlockBytes: number;
    startedAt: number;
    endedAt: number;
  }): Promise<void> | void;
  /** 状态变化通知；只返回不含精确证据的摘要。 */
  onProgress(progress: BitfsBuyerPurchaseProgress): void;
}

/** 单报价买方协议端口；相同会话串行处理并可按 exact bytes 重放。 */
export class BitfsBuyerProtocol {
  private readonly locks = new Map<string, Promise<void>>();
  private readonly poolFeeReserves = new Map<string, bigint>();
  private readonly purchaseConfigs = new Map<string, { openingAmountSatoshis: string }>();
  /** 当前 Worker 进程内各买方会话的 Kind 5 发送时刻；重启后不伪造速度样本。 */
  private readonly contentRequestStartedAtMs = new Map<string, number>();
  private readonly poolStateCache = new Map<string, {
    state: BitfsBuyerLocalPaymentState;
    openingPool: BuyerPoolEvidence;
    paymentIds: Set<string>;
    legacyCount: number;
  }>();
  constructor(private readonly deps: BitfsBuyerProtocolDeps) {}

  /** 报价连接可以早于购买。点击购买才采用最新费率；已有开池证据始终恢复原费率和预留。 */
  async configureOpeningBudget(input: { sessionId: string; feeRate?: bigint }): Promise<bigint> {
    let reserve = 0n;
    await this.serial(input.sessionId, async () => {
      const configuration = await this.deps.sessions.getEvidence(input.sessionId, "opening-configuration");
      if (configuration) {
        const saved = JSON.parse(new TextDecoder().decode(configuration)) as { minerFeeRateSatoshisPerKilobyte: string; openingAmountSatoshis: string };
        const rate = BigInt(saved.minerFeeRateSatoshisPerKilobyte);
        const planRaw = await this.deps.sessions.getEvidence(input.sessionId, "download-plan");
        if (!planRaw) throw new Error("已固定费用池缺少原始下载预算证据");
        const content = BigInt((JSON.parse(new TextDecoder().decode(planRaw)) as { contentBudgetSatoshis: string }).contentBudgetSatoshis);
        reserve = BigInt(saved.openingAmountSatoshis) - content;
        if (rate < 1n || reserve < 0n) throw new Error("已固定费用池的费率或预算无效");
        this.deps.minerFeeRateSatoshisPerKilobyte = rate;
      } else {
        if (input.feeRate !== undefined) {
          if (input.feeRate < 1n) throw new Error("开池费率必须为正数");
          this.deps.minerFeeRateSatoshisPerKilobyte = input.feeRate;
        }
        const quote = acceptBuyerQuote(bitfsWorkflowFacts(this.deps.nowMs()), await this.requiredEvidence(input.sessionId, "kind1-quote"));
        const services = await this.deps.arbitrationServices?.();
        const arbiter = services
          ? quote.terms.supportedArbiterPublicKeys.find(key => services.some(service => service.publicKeyHex === bytesToHex(key)))
          : quote.terms.supportedArbiterPublicKeys[0];
        if (!arbiter) throw new Error("报价没有可用仲裁方");
        const minerFee = await bitfsPoolSettlementFee({ buyerPublicKey: this.deps.signer.publicKey(), sellerPublicKey: quote.sellerPublicKey, arbiterPublicKey: arbiter }, this.deps.minerFeeRateSatoshisPerKilobyte);
        reserve = minerFee;
      }
      this.poolFeeReserves.set(input.sessionId, reserve);
    });
    return reserve;
  }

  /** 由用户明确点击购买后准备并发送 Kind 2；尚未广播资金池交易。 */
  async startPurchase(input: {
    sessionId: string;
    stream: BitfsBuyerStream;
    /** 本卖家池的固定开池金额，由调度器按待购内容提供（必填）；宿主不估算。 */
    openingAmountSatoshis?: string;
    /** 开池金额中可用于 Seed/Block 付款的预算，不含矿工费（必填）；由调度器提供。 */
    contentBudgetSatoshis?: string;
    /** 本池专用于 Seed 的预算；每个可接替费用池按自己的 Seed 报价预留。 */
    seedBudgetSatoshis?: string;
    /** 本池是否参加唯一 Seed 的认领；已购买 Seed 后新开的池不参加。 */
    seedBudgetReserved?: boolean;
    /** 本池专用于 Block 的预算。 */
    blockBudgetSatoshis?: string;
    /** 最近已确认速度；未知时为 null。 */
    recentBytesPerSecond?: string | null;
    /** 本次查询卖方多数票；点击购买后固定。 */
    mediaType?: string;
  }): Promise<BitfsBuyerPurchaseProgress> {
    let result: BitfsBuyerPurchaseProgress | undefined;
    await this.serial(input.sessionId, async () => { result = await this.startPurchaseNow(input); });
    return result!;
  }

  /** 付款签名生成前允许取消；先记取消意图，再通过既有 Kind 12/13 回收费用池。 */
  async cancelPurchase(input: { sessionId: string; stream: BitfsBuyerStream }): Promise<BitfsBuyerPurchaseProgress> {
    let result: BitfsBuyerPurchaseProgress | undefined;
    await this.serial(input.sessionId, async () => { result = await this.cancelPurchaseNow(input); });
    return result!;
  }

  /** 执行内核指定的逐次购买；报价来自本次命令，而不是池开立时的报价。 */
  async dispatchRequest(input: { sessionId: string; quoteRaw: Uint8Array; contentIds: readonly string[]; maxPayment: string; stream: BitfsBuyerStream }): Promise<void> {
    await this.serial(input.sessionId, async () => {
      this.deps.assertCurrentContext();
      const record = await this.requiredSession(input.sessionId);
      if ((record.phase !== "funded" && record.phase !== "quote-selected") || record.pendingAuthorizationId) throw new Error("BitFS 当前池已有未决购买，不能创建另一份授权");
      this.assertDownloadPlan(record);
      const quote = acceptBuyerQuote(bitfsWorkflowFacts(this.deps.nowMs()), input.quoteRaw);
      const seedHash = bytesToHex(quote.terms.seedHash);
      const contentHashes = input.contentIds.map(hexToBytes);
      const needsSeed = input.contentIds.some(id => id !== seedHash);
      const seed = needsSeed ? await this.readStagedSeed(input.sessionId) : undefined;
      // 此处核对调度器冻结的金额。授权时由协议检查清单归属和报价。
      const tail = seed && bytesToHex(seed.subarray(-32));
      const actual = input.contentIds.reduce((sum, id) => sum + (id === seedHash
        ? quote.terms.seedPriceSatoshis
        : id === tail ? quote.terms.tailPriceSatoshis : quote.terms.fullBlockPriceSatoshis), 0n);
      if (actual !== BigInt(input.maxPayment)) throw new Error("BitFS 本次报价费用与内核冻结授权不一致");
      const outcome = await this.deps.downloadPlan.dispatchContent(input.sessionId, input.contentIds, actual === 0n);
      if (outcome !== "dispatched") throw new Error("BitFS 内核工作与本地内容归属冲突");
      // 本批金额为零走无池统一路径（不触达费用池证据）；大于零走既有池路径。
      await this.prepareAndSendRequest({
        sessionId: input.sessionId, quoteRaw: input.quoteRaw, contentHashes, seed, stream: input.stream,
        poolLess: actual === 0n
      });
    });
  }

  /**
   * 无池会话只保存采购清单与调度策略，不建立资金记录。
   * 仅当调度器以 poolId=null 派发零额批次时使用；会话本身与付费池会话共用
   * 同一 journal/证据/暂存/入库流程，区别仅在于不携带付款授权。
   */
  async ensurePoolLessSession(input: { sessionId: string; quoteRaw: Uint8Array }): Promise<void> {
    await this.serial(input.sessionId, async () => {
      this.deps.assertCurrentContext();
      let record = await this.requiredSession(input.sessionId);
      if (record.evidence.includes("download-plan")) return;
      if (record.phase !== "quote-selected") throw new Error("BitFS 无池会话状态不允许激活");
      const quote = acceptBuyerQuote(bitfsWorkflowFacts(this.deps.nowMs()), input.quoteRaw);
      await this.persistPurchaseManifest(record, {
        seedHashHex: bytesToHex(quote.terms.seedHash),
        fileSizeBytes: quote.terms.fileSizeBytes.toString(10),
        recommendedFilename: quote.terms.recommendedFilename,
        mediaType: quote.terms.mediaType,
      });
      record = await this.requiredSession(record.sessionId);
      await this.deps.sessions.putEvidence(record.sessionId, record.revision, "download-plan",
        new TextEncoder().encode(JSON.stringify({ priority: this.deps.selectionPriority })), this.deps.nowMs());
    });
  }

  /**
   * 无池零额交付统一处理：协议验货（无池）→ 先持久化 Kind 6 证据 → 暂存 →
   * 计划完成 → 通知调度器 → 入库。任一步骤中断后重放同一 Kind 6 均从已保存
   * 证据继续（暂存覆盖写、计划完成幂等、未决请求在最后清除）。
   */
  private async handlePoolLessDelivery(input: {
    sessionId: string;
    authorizationId: string;
    quoteRaw: Uint8Array;
    rawKind5: Uint8Array;
    rawKind6: Uint8Array;
    unified: ReturnType<typeof decodeContentRequest>;
  }): Promise<void> {
    const receivedAtMs = monotonicNowMs();
    const { sessionId, authorizationId } = input;
    this.assertDownloadPlan(await this.requiredSession(sessionId));
    const record0 = await this.requiredSession(sessionId);
    const seedHashHex = record0.seedHashHex;
    const hashesHex = input.unified.contentHashes.map(bytesToHex);
    const needsSeed = hashesHex.some(hash => hash !== seedHashHex);
    const seedStaged = needsSeed ? await this.readStagedSeed(sessionId) : undefined;
    const verifiedAt = await this.deliveryTime(sessionId, authorizationId);
    const verified = await verifyContentDelivery(bitfsWorkflowFacts(verifiedAt), {
      authorization: { rawKind1: input.quoteRaw, rawKind5: input.rawKind5 },
      deliveryRaw: input.rawKind6,
      ...(seedStaged === undefined ? {} : { seed: seedStaged }),
    });
    this.deps.assertCurrentContext();
    if (verified.paymentRequired) throw new Error("BitFS 无池请求不应产生付款责任");
    const deliveryName = `kind6-content-delivery-${authorizationId}` as const;
    let record = (await this.deps.sessions.get(sessionId)) ?? record0;
    if (!record.evidence.includes(deliveryName)) {
      record = await this.deps.sessions.putEvidence(sessionId, record.revision, deliveryName, input.rawKind6, this.deps.nowMs());
    }
    await this.saveVerification(sessionId, authorizationId, verifiedAt);
    for (let index = 0; index < verified.payloads.length; index += 1) {
      const hashHex = hashesHex[index]!;
      await this.stageBytes(sessionId, hashHex === seedHashHex ? undefined : hashHex, verified.payloads[index]!);
    }
    const isSeedOnly = hashesHex.length === 1 && hashesHex[0] === seedHashHex;
    if (isSeedOnly) {
      await this.deps.downloadPlan.completeSeed(sessionId, "0");
      const blockHashes = await this.getAllBlockHashes(sessionId, seedHashHex);
      await this.deps.downloadPlan.setBlockHashes(blockHashes);
    } else {
      if (hashesHex.includes(seedHashHex)) throw new Error("BitFS 无池 Block 批次不能混入 Seed");
      await this.deps.downloadPlan.completeBlocks(sessionId, hashesHex.map(blockHashHex => ({ blockHashHex, paidSatoshis: "0" })));
    }
    const effectiveBlockBytes = verified.payloads.reduce((sum, payload, index) =>
      hashesHex[index] === seedHashHex ? sum : sum + payload.byteLength, 0);
    const startedAtMs = this.contentRequestStartedAtMs.get(sessionId);
    const startedAt = startedAtMs === undefined ? Math.max(1, receivedAtMs - 1) : Math.max(1, startedAtMs);
    if (this.deps.dispatchMode) {
      await this.deps.onDispatchedDelivery?.({
        sessionId, contentIds: hashesHex, accepted: hashesHex,
        paidSatoshis: "0", acceptedBlockBytes: effectiveBlockBytes, startedAt, endedAt: receivedAtMs,
      });
    }
    try {
      await this.deps.onVerifiedDelivery?.({
        sessionId,
        authorizationIdHex: authorizationId,
        effectiveBlockBytes,
        elapsedMs: Math.max(1, receivedAtMs - startedAt),
      });
    } catch { /* 速度样本失败不回滚已验收内容（与付费路径一致）。 */ }
    this.contentRequestStartedAtMs.delete(sessionId);
    const downloadPlan = await this.deps.downloadPlan.snapshot();
    const fileReady = downloadPlan.totalBlockCount !== null && downloadPlan.completedBlockCount === downloadPlan.totalBlockCount;
    record = (await this.deps.sessions.get(sessionId)) ?? record;
    if (record.phase === "completed") return;
    if (fileReady) {
      const allBlockHashes = await this.getAllBlockHashes(sessionId, seedHashHex);
      record = await this.deps.sessions.update(sessionId, record.revision, { phase: "content-committing" }, this.deps.nowMs());
      await this.commitStagedFile(sessionId, seedHashHex, allBlockHashes);
      try { await this.deps.onContentCommitted?.(seedHashHex); } catch { /* 文件已提交；索引刷新失败不回滚。 */ }
      record = await this.deps.sessions.update(sessionId, record.revision, { phase: "completed", pendingAuthorizationId: undefined }, this.deps.nowMs());
      this.progress(sessionId, "completed", "0", downloadPlan.completedBlockCount, allBlockHashes.length, "文件已写入本地");
      this.deps.onDownloadPlanChanged?.();
      return;
    }
    record = await this.deps.sessions.update(sessionId, record.revision, { phase: "quote-selected", pendingAuthorizationId: undefined }, this.deps.nowMs());
  }

  /** Reconcile an exact opening approved by the seller before an interruption. */
  async recoverDispatchedOpening(sessionId: string, stream: BitfsBuyerStream): Promise<void> {
    await this.serial(sessionId, async () => {
      const record = await this.requiredSession(sessionId);
      const savedKind4 = await this.deps.sessions.getEvidence(sessionId, "kind4-funding-delivery");
      if (savedKind4) {
        this.deps.assertCurrentContext();
        await stream.send(savedKind4);
        this.assertDownloadPlan(record);
        await this.deps.onPoolUsable?.({ sessionId });
        return;
      }
      const savedKind3 = await this.requiredEvidence(sessionId, "kind3-opening-response");
      if (record.phase === "opening-presign" || record.phase === "funding-prepared") {
        await this.handleOpeningResponse(sessionId, 3, savedKind3, stream);
        return;
      }
      const result = await this.deps.task.submitOrReconcileFunding(sessionId);
      if (!result.kind4) throw new Error("BitFS 开池交易仍待核对");
      this.deps.assertCurrentContext();
      await stream.send(result.kind4);
      this.assertDownloadPlan(record);
      await this.deps.onPoolUsable?.({ sessionId });
    });
  }

  /** Restore the seller's last journaled payment before resuming a close. */
  async replayLatestDispatchedPayment(sessionId: string, stream: BitfsBuyerStream): Promise<void> {
    await this.serial(sessionId, async () => {
      const previous = await this.readCurrentPoolState(sessionId);
      if (!previous.authorizationIdHex) return;
      const payment = await this.requiredEvidence(sessionId, `kind7-payment-update-${previous.authorizationIdHex}`);
      this.deps.assertCurrentContext();
      await stream.send(payment);
    });
  }

  /** 已验货的无池请求可以脱离连接恢复，即使上次已完成计划但调度器尚未确认。 */
  async restoreLocalDelivery(sessionId: string, id: string): Promise<void> {
    await this.serial(sessionId, async () => {
      const rawKind5 = await this.requiredEvidence(sessionId, `kind5-content-request-${id}`);
      const rawKind6 = await this.requiredEvidence(sessionId, `kind6-content-delivery-${id}`);
      const quoteRaw = await readBitfsRequestQuote(this.deps.sessions, sessionId, id);
      const unified = decodeContentRequest(decodeSignedContentRequest(rawKind5).paymentAuthorizationCBOR);
      if (unified.paymentAuthorization) throw new Error("付款授权必须通过原池恢复");
      await this.handlePoolLessDelivery({sessionId, authorizationId: id, quoteRaw, rawKind5, rawKind6, unified});
    });
  }

  /** Replay the saved purchase authorization byte for byte. */
  async replayDispatchedRequest(input: { sessionId: string; stream: BitfsBuyerStream; contentIds?: string[] }): Promise<boolean> {
    let sent = false;
    await this.serial(input.sessionId, async () => {
      let record = await this.requiredSession(input.sessionId);
      if (!record.pendingAuthorizationId && input.contentIds && record.evidence.some(name => name.startsWith("kind7-payment-update-"))) {
        // 计划可能已完成但内核尚未确认。只重放同一池、同一有序批次的最后一笔付款。
        const id = (await this.readCurrentPoolState(input.sessionId)).authorizationIdHex;
        if (id && record.evidence.includes(`delivery-verified-at-${id}`)) {
          const raw = await this.requiredEvidence(input.sessionId, `kind5-content-request-${id}`);
          const hashes = decodeContentRequest(decodeSignedContentRequest(raw).paymentAuthorizationCBOR).contentHashes.map(bytesToHex);
          if (hashes.length === input.contentIds.length && hashes.every((hash, i) => hash === input.contentIds![i])) {
            record = await this.deps.sessions.update(input.sessionId, record.revision, { pendingAuthorizationId: id }, this.deps.nowMs());
          }
        }
      }
      if (!record.pendingAuthorizationId) return;
      const local = await this.deps.sessions.getEvidence(input.sessionId, `kind6-content-delivery-${record.pendingAuthorizationId}`);
      if (local) {
        await this.handleContentDelivery(input.sessionId, 6, local, input.stream);
        sent = true;
        return;
      }
      const bytes = await this.requiredEvidence(input.sessionId, `kind5-content-request-${record.pendingAuthorizationId}`);
      this.deps.assertCurrentContext();
      this.contentRequestStartedAtMs.set(input.sessionId, monotonicNowMs());
      await input.stream.send(bytes);
      sent = true;
    });
    return sent;
  }

  /** 响应其他卖家完成付款后，尝试分配此池的下一份内容。 */
  async continueSharedDownload(input: { sessionId: string; stream: BitfsBuyerStream }): Promise<void> {
    if (this.deps.dispatchMode) return;
    await this.serial(input.sessionId, async () => {
      const record = await this.requiredSession(input.sessionId);
      if (record.phase !== "funded" || !record.evidence.includes("download-plan")) return;
      const quote = acceptBuyerQuote(bitfsWorkflowFacts(this.deps.nowMs()), await this.requiredEvidence(input.sessionId, "kind1-quote"));
      await this.continueSharedFundedPool(input.sessionId, quote, input.stream);
    });
  }

  private async cancelPurchaseNow(input: { sessionId: string; stream: BitfsBuyerStream }): Promise<BitfsBuyerPurchaseProgress> {
    this.deps.assertCurrentContext();
    let record = await this.requiredSession(input.sessionId);
    const cancellationAlreadyStarted = record.phase === "cancel-closing-pool" || record.phase === "cancel-close-unknown";
    if (record.phase === "cancelled") return this.progressForSession(input.sessionId);
    if (record.phase === "quote-selected") {
      const openingMayHaveReservedFunding = record.evidence.includes("opening-configuration")
        || record.evidence.includes("funding-transaction");
      if (openingMayHaveReservedFunding) {
        record = await this.deps.sessions.update(input.sessionId, record.revision, { phase: "cancel-opening" }, this.deps.nowMs());
        await this.deps.task.cancelUnfundedOpening(input.sessionId);
      } else {
        record = await this.deps.sessions.update(input.sessionId, record.revision, { phase: "cancelled" }, this.deps.nowMs());
      }
      if (record.evidence.includes("download-plan")) {
        await this.deps.downloadPlan.closePool(input.sessionId);
        this.deps.onDownloadPlanChanged?.();
      }
      this.progress(input.sessionId, "cancelled", "0", 0, 0, "购买已取消；未派发的开池资金预留已安全释放。");
      return this.progressForSession(input.sessionId);
    }
    if (record.phase === "opening-presign" || record.phase === "funding-prepared" || record.phase === "cancel-opening") {
      if (record.evidence.includes("kind3-opening-response") || record.evidence.includes("kind4-funding-delivery")) {
        throw new Error("卖方已完成开池预签；等待资金交易状态明确后才能关池取消");
      }
      if (record.phase !== "cancel-opening") {
        record = await this.deps.sessions.update(input.sessionId, record.revision, { phase: "cancel-opening" }, this.deps.nowMs());
      }
      this.progress(input.sessionId, "cancelling-opening", this.readOpeningAmount(input.sessionId), 0, 0, "正在释放尚未派发的开池资金预留。");
      await this.deps.task.cancelUnfundedOpening(input.sessionId);
      if (record.evidence.includes("download-plan")) {
        await this.deps.downloadPlan.closePool(input.sessionId);
        this.deps.onDownloadPlanChanged?.();
      }
      this.progress(input.sessionId, "cancelled", this.readOpeningAmount(input.sessionId), 0, 0, "购买已取消；开池资金未广播，资金预留已释放。");
      return this.progressForSession(input.sessionId);
    }
    if (!cancellationAlreadyStarted) {
      if (record.phase !== "funded" && record.phase !== "request-prepared") {
        throw new Error("当前阶段已有付款或正在关池；为避免冲突，不能取消购买");
      }
      if (record.phase === "request-prepared" && !record.pendingAuthorizationId) {
        throw new Error("当前内容请求缺少付款授权编号；为避免误关池，不能取消购买");
      }
      if (record.pendingAuthorizationId) {
        const authorizationId = record.pendingAuthorizationId;
        const paymentEvidence = [
          `kind7-payment-update-${authorizationId}`,
          `kind7-payment-sign-digest-${authorizationId}`,
          `kind7-payment-signature-${authorizationId}`,
        ];
        if (paymentEvidence.some((name) => record.evidence.includes(name as import("./sessionJournal.js").BitfsEvidenceName))) {
          throw new Error("当前内容请求已有付款签名；不能通过取消关池替代正常付款结算");
        }
      }
      for (const required of ["kind2-opening-request", "kind3-opening-response", "funding-transaction"] as const) {
        if (!record.evidence.includes(required) || !(await this.deps.sessions.getEvidence(input.sessionId, required))) {
          throw new Error("费用池证据不完整；暂不能安全取消购买");
        }
      }
      record = await this.deps.sessions.update(input.sessionId, record.revision, {
        phase: "cancel-closing-pool",
        pendingTxid: undefined,
        pendingAuthorizationId: undefined,
      }, this.deps.nowMs());
    }
    const quote = inspectFileQuoteEvidence(await this.requiredEvidence(input.sessionId, "kind1-quote"));
    const totalBlocks = await this.totalBlocksForProgress(input.sessionId, bytesToHex(quote.terms.seedHash), quote.terms.fileSizeBytes);
    const verifiedBlocks = await this.countCompletedBlocks();
    try {
      await this.prepareAndSendClose(input.sessionId, verifiedBlocks, totalBlocks ?? 0, input.stream);
    } catch (error) {
      const latest = await this.requiredSession(input.sessionId);
      if (latest.evidence.includes("kind12-close-request")
        && (latest.phase === "cancel-closing-pool" || latest.phase === "cancel-close-unknown")) {
        if (latest.phase === "cancel-closing-pool") {
          await this.deps.sessions.update(input.sessionId, latest.revision, { phase: "cancel-close-unknown" }, this.deps.nowMs());
        }
        this.progress(input.sessionId, "cancel-unknown", this.readOpeningAmount(input.sessionId), verifiedBlocks, totalBlocks,
          "取消关池请求的发送结果暂时未知；费用池继续受保护，可在卖方连接恢复后重发同一请求");
        return this.progressForSession(input.sessionId);
      }
      throw error;
    }
    return this.progressForSession(input.sessionId);
  }

  private async startPurchaseNow(input: {
    sessionId: string;
    stream: BitfsBuyerStream;
    openingAmountSatoshis?: string;
    contentBudgetSatoshis?: string;
    seedBudgetSatoshis?: string;
    seedBudgetReserved?: boolean;
    blockBudgetSatoshis?: string;
    recentBytesPerSecond?: string | null;
    /** 本次查询卖方多数票；点击购买后固定。 */
    mediaType?: string;
  }): Promise<BitfsBuyerPurchaseProgress> {
    this.deps.assertCurrentContext();
    let record = await this.requiredSession(input.sessionId);
    if (record.phase !== "quote-selected" && record.phase !== "opening-presign" && record.phase !== "funding-prepared") {
      if (record.evidence.includes("kind2-opening-request")
        && ["funding-unknown", "funded", "request-prepared", "delivery-verified", "payment-unknown", "content-committing", "completed"].includes(record.phase)) {
        return this.progressForSession(input.sessionId);
      }
      throw new Error("该 BitFS 报价已进入购买流程或无法恢复");
    }
    const quoteRaw = await this.requiredEvidence(record.sessionId, "kind1-quote");
    traceBitfs("buyer.protocol.start.begin", () => ({
      sessionId: record.sessionId, phase: record.phase, revision: record.revision,
      seedHashHex: record.seedHashHex,
      openingAmountSatoshis: input.openingAmountSatoshis,
      contentBudgetSatoshis: input.contentBudgetSatoshis,
      evidence: record.evidence,
    }));
    const quote = acceptBuyerQuote(bitfsWorkflowFacts(this.deps.nowMs()), quoteRaw);
    // fileSizeBytes 仅为报价声明的展示信息（未知统一为 0），不得据此判断文件为空；
    // 空与否以已验证 Seed 的空清单确定。恢复清单同样允许 "0"。
    await this.persistPurchaseManifest(record, {
      seedHashHex: bytesToHex(quote.terms.seedHash),
      fileSizeBytes: quote.terms.fileSizeBytes.toString(10),
      recommendedFilename: quote.terms.recommendedFilename,
      mediaType: input.mediaType ?? quote.terms.mediaType,
    });
    record = await this.requiredSession(record.sessionId);
    // 开池预算必须由调度器按具体待购内容提供（Seed 未知时先买 Seed，不预融资正文）；
    // 宿主不得按报价声明长度估算整份文件预融资。
    const feeReserve = this.poolFeeReserves.get(record.sessionId);
    if (feeReserve === undefined) throw new Error("费用池结算预算尚未配置");
    if (input.openingAmountSatoshis === undefined || input.contentBudgetSatoshis === undefined) {
      throw new Error("开池预算必须由调度器按待购内容提供；宿主不按报价长度估算");
    }
    const openingAmount = parseSatoshiAmount(input.openingAmountSatoshis);
    const contentBudget = parseSatoshiAmount(input.contentBudgetSatoshis);
    const seedBudget = parseSatoshiAmount(input.seedBudgetSatoshis ?? quote.terms.seedPriceSatoshis.toString(10));
    const seedBudgetReserved = input.seedBudgetReserved ?? true;
    const blockBudget = parseSatoshiAmount(input.blockBudgetSatoshis ?? (contentBudget - seedBudget).toString(10));
    if (contentBudget < 0n || openingAmount !== contentBudget + feeReserve) {
      throw new Error("本卖家池的固定预算不足或与手续费预留不匹配；未派发资金");
    }
    if (seedBudget + blockBudget !== contentBudget
      || (seedBudgetReserved && seedBudget < quote.terms.seedPriceSatoshis)
      || (!seedBudgetReserved && seedBudget !== 0n)
      || (!seedBudgetReserved && blockBudget < (quote.terms.tailPriceSatoshis < quote.terms.fullBlockPriceSatoshis ? quote.terms.tailPriceSatoshis : quote.terms.fullBlockPriceSatoshis))) {
      throw new Error("本卖家池的 Seed/Block 预算无效；未派发资金");
    }
    if (openingAmount <= 0n || openingAmount > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("BitFS 最高开池预算超出当前钱包安全金额范围");
    }
    const openingAmountSatoshis = openingAmount.toString(10);
    this.purchaseConfigs.set(record.sessionId, { openingAmountSatoshis });
    const downloadPlanEvidence = new TextEncoder().encode(JSON.stringify({
      contentBudgetSatoshis: contentBudget.toString(10),
      seedBudgetSatoshis: seedBudget.toString(10),
      seedBudgetReserved,
      blockBudgetSatoshis: blockBudget.toString(10),
      priority: this.deps.selectionPriority,
      recentBytesPerSecond: input.recentBytesPerSecond ?? null,
    }));
    const priorDownloadPlan = await this.deps.sessions.getEvidence(record.sessionId, "download-plan");
    if (priorDownloadPlan && !equal(priorDownloadPlan, downloadPlanEvidence)) {
      throw new Error("同一买家会话的费用池预算或卖家优先级已固定；拒绝替换");
    }
    if (!priorDownloadPlan) {
      record = await this.deps.sessions.putEvidence(record.sessionId, record.revision, "download-plan", downloadPlanEvidence, this.deps.nowMs());
    }
    await this.registerSharedPlanPool(record.sessionId, quote, openingAmountSatoshis);
    // Seed 未知时总数未知（null）；报价长度未知填 0 时不得认定为已验证的空文件。
    const totalBlockCount = await this.totalBlocksForProgress(record.sessionId, bytesToHex(quote.terms.seedHash), quote.terms.fileSizeBytes);
    this.progress(record.sessionId, "opening", openingAmountSatoshis, 0, totalBlockCount, "正在准备开池交易；资金尚未广播");
    try {
      const configured = await this.deps.arbitrationServices?.();
      const selected = configured?.find(service => quote.terms.supportedArbiterPublicKeys.some(key => bytesToHex(key) === service.publicKeyHex));
      const arbiterPublicKeyHex = configured ? selected?.publicKeyHex ?? "" : quote.terms.supportedArbiterPublicKeys[0] ? bytesToHex(quote.terms.supportedArbiterPublicKeys[0]) : "";
      if (configured && !selected) throw new Error("报价没有本网络已配置的可信仲裁服务");
      if (selected) {
        const current = await this.requiredSession(record.sessionId);
        await this.deps.sessions.putEvidence(record.sessionId, current.revision, "arbitration-endpoint", new TextEncoder().encode(JSON.stringify({ publicKeyHex: selected.publicKeyHex, address: selected.address })), this.deps.nowMs());
      }
      if (!arbiterPublicKeyHex) throw new Error("签名报价没有支持的仲裁方，不能安全开池");
      traceBitfs("buyer.protocol.blockHeight.start", () => ({
        sessionId: record.sessionId, arbiterPublicKeyHex,
        phase: record.phase, evidence: record.evidence,
      }));
      const currentBlockHeight = await this.deps.blockHeight();
      traceBitfs("buyer.protocol.blockHeight.finish", () => ({
        sessionId: record.sessionId, height: currentBlockHeight,
      }));
      this.deps.assertCurrentContext();
      const expiryLockTime = deriveBitfsPoolRefundLockHeight(currentBlockHeight, this.deps.refundDelayBlocks);
      traceBitfs("buyer.protocol.prepareOpening.start", () => ({
        sessionId: record.sessionId, openingAmountSatoshis,
        expiryLockTime, minerFeeRateSatoshisPerKilobyte: this.deps.minerFeeRateSatoshisPerKilobyte.toString(10),
        arbiterPublicKeyHex,
      }));
      const rawKind2 = await this.deps.task.prepareOpening({
        sessionId: record.sessionId,
        openingAmountSatoshis,
        expiryLockTime,
        minerFeeRateSatoshisPerKilobyte: this.deps.minerFeeRateSatoshisPerKilobyte,
        arbiterPublicKeyHex,
      });
      const preparedRecord = await this.requiredSession(record.sessionId);
      traceBitfs("buyer.protocol.prepareOpening.finish", () => ({
        sessionId: record.sessionId, kind2Bytes: rawKind2.byteLength,
        phase: preparedRecord.phase, evidence: preparedRecord.evidence,
      }));
      this.deps.assertCurrentContext();
      traceBitfs("buyer.protocol.kind2.send.start", () => ({
        sessionId: record.sessionId, kind2Bytes: rawKind2.byteLength,
      }));
      await input.stream.send(rawKind2);
      traceBitfs("buyer.protocol.kind2.send.finish", () => ({
        sessionId: record.sessionId, kind2Bytes: rawKind2.byteLength,
      }));
      this.progress(record.sessionId, "opening", openingAmountSatoshis, 0, totalBlockCount, "已发送开池预签请求，等待卖方 Kind 3");
      return this.snapshot(record.sessionId, "opening", openingAmountSatoshis, 0, totalBlockCount, "等待卖方预签");
    } catch (error) {
      await this.markFailed(record.sessionId, openingAmountSatoshis, totalBlockCount, error);
      throw error;
    }
  }

  /** 处理 DataChannel 的 Kind 3 与 Kind 6；重复帧重放首次持久化的 Artifact。 */
  async onFrame(input: { sessionId: string; rawArtifact: Uint8Array; stream: BitfsBuyerStream }): Promise<void> {
    await this.serial(input.sessionId, async () => {
      this.deps.assertCurrentContext();
      const artifact = parse(input.rawArtifact.slice());
      if (artifact.kind === 1) {
        const savedQuote = await this.requiredEvidence(input.sessionId, "kind1-quote");
        if (!equal(savedQuote, artifact.bytes())) throw new Error("同一 BitFS 会话收到不同报价，已拒绝替换报价");
        return;
      }
      if (artifact.kind === 3) {
        const record = await this.requiredSession(input.sessionId);
        if (record.phase === "cancel-opening" || record.phase === "cancelled") return;
        await this.handleOpeningResponse(input.sessionId, artifact.kind, artifact.bytes(), input.stream);
        return;
      }
      if (artifact.kind === 6) {
        const record = await this.requiredSession(input.sessionId);
        if (["cancel-closing-pool", "cancel-close-unknown", "cancelled"].includes(record.phase)) {
          // 取消意图已经先落盘。此后到达的迟到交付不再触发新的付款签名。
          return;
        }
        await this.handleContentDelivery(input.sessionId, artifact.kind, artifact.bytes(), input.stream);
        return;
      }
      if (artifact.kind === 13) {
        await this.handleCloseResponse(input.sessionId, artifact.bytes(), input.stream);
        return;
      }
      throw new Error(`买方当前不接受 Kind ${artifact.kind}`);
    });
  }

  /** 返回最近一个仍未完成的买方会话进度。 */
  async progressForSession(sessionId: string): Promise<BitfsBuyerPurchaseProgress> {
    const record = await this.requiredSession(sessionId);
    const quoteRaw = await this.requiredEvidence(record.sessionId, "kind1-quote");
    const quote = inspectFileQuoteEvidence(quoteRaw);
    const blockCount = await this.totalBlocksForProgress(record.sessionId, bytesToHex(quote.terms.seedHash), quote.terms.fileSizeBytes);
    const opening = this.readOpeningAmount(record.sessionId);
    const verifiedBlockCount = await this.countCompletedBlocks();
    return this.snapshot(record.sessionId, phaseFor(record), opening, verifiedBlockCount, blockCount, null);
  }

  private async persistPurchaseManifest(record: BitfsSessionRecord, manifest: Omit<BitfsBuyerPurchaseManifest, "format" | "version">): Promise<void> {
    const bytes = encodeBitfsBuyerPurchaseManifest(manifest);
    const existing = await this.deps.sessions.getEvidence(record.sessionId, "purchase-manifest");
    if (existing) {
      if (!equal(existing, bytes)) throw new Error("已固定 BitFS 入库清单与当前报价不一致");
      return;
    }
    const latest = await this.requiredSession(record.sessionId);
    await this.deps.sessions.putEvidence(record.sessionId, latest.revision, "purchase-manifest", bytes, this.deps.nowMs());
  }

  private async handleOpeningResponse(sessionId: string, _kind: WireKind, rawKind3: Uint8Array, stream: BitfsBuyerStream): Promise<void> {
    const record = await this.requiredSession(sessionId);
    if (!["opening-presign", "funding-prepared"].includes(record.phase)) return;
    this.assertDownloadPlan(record);
    const quote = inspectFileQuoteEvidence(await this.requiredEvidence(sessionId, "kind1-quote"));
    const amount = this.readOpeningAmount(sessionId);
    const totalBlocks = await this.totalBlocksForProgress(sessionId, bytesToHex(quote.terms.seedHash), quote.terms.fileSizeBytes);
    await this.deps.task.acceptOpeningResponse({ sessionId, rawKind3 });
    this.deps.assertCurrentContext();
    this.progress(sessionId, "funding", amount, 0, totalBlocks, "卖方已预签，正在提交开池交易");
    const result = await this.deps.task.submitOrReconcileFunding(sessionId);
    this.deps.assertCurrentContext();
    if (result.outcome.status === "failed") throw new Error("BitFS 开池资金交易未广播");
    if (!result.kind4) {
      this.progress(sessionId, "funding-unknown", amount, 0, totalBlocks, "开池交易结果未知，已保留原交易供手动处理");
      throw Object.assign(new Error("BitFS 开池结果待处理"), { code: "funding-unknown" });
    }
    await stream.send(result.kind4);
    await this.deps.onPoolUsable?.({ sessionId });
    await this.continueSharedFundedPool(sessionId, quote, stream);
  }

  /** 按预算为多个池分配不同 Block，并共用一份已付款 Seed。 */
  private async continueSharedFundedPool(sessionId: string, quote: ReturnType<typeof acceptBuyerQuote>, stream: BitfsBuyerStream): Promise<void> {
    if (this.deps.dispatchMode) return;
    const beforeActivation = await this.deps.downloadPlan.snapshot();
    if (beforeActivation.stopRequested || beforeActivation.pools.find(pool => pool.sessionId === sessionId)?.retired) {
      await this.closeStoppedSharedPool(sessionId, quote, stream);
      return;
    }
    await this.deps.downloadPlan.activatePool(sessionId);
    this.deps.onDownloadPlanChanged?.();
    if ((await this.deps.downloadPlan.snapshot()).stopRequested) {
      await this.closeStoppedSharedPool(sessionId, quote, stream);
      return;
    }
    const seedHashHex = bytesToHex(quote.terms.seedHash);
    const seedBytes = await this.readStagedBytes(sessionId, "seed.bin");
    if (!seedBytes) {
      const claim = await this.deps.downloadPlan.claimSeed(sessionId, this.deps.selectionPriority);
      if (claim === "assigned") {
        if ((await this.deps.downloadPlan.snapshot()).stopRequested) {
          await this.closeStoppedSharedPool(sessionId, quote, stream);
        } else {
          await this.prepareAndSendRequest({ sessionId, contentHashes: [quote.terms.seedHash.slice()], stream });
          this.deps.onDownloadPlanChanged?.();
        }
      } else if (claim === "stopped") {
        await this.closeStoppedSharedPool(sessionId, quote, stream);
      } else {
        this.progress(sessionId, "requesting-seed", this.readOpeningAmount(sessionId), 0,
          await this.totalBlocksForProgress(sessionId, bytesToHex(quote.terms.seedHash), quote.terms.fileSizeBytes), "等待已获分配的卖家池交付 Seed");
      }
      return;
    }
    const plan = await this.deps.downloadPlan.snapshot();
    if (plan.stopRequested) {
      await this.closeStoppedSharedPool(sessionId, quote, stream);
      return;
    }
    if (!plan.seedCompleted) {
      this.progress(sessionId, "requesting-seed", this.readOpeningAmount(sessionId), 0,
        await this.totalBlocksForProgress(sessionId, bytesToHex(quote.terms.seedHash), quote.terms.fileSizeBytes), "已收到 Seed，正在等待本地付款证据提交");
      return;
    }
    if (plan.blockHashesHex === null) {
      const hashes = await this.getAllBlockHashes(sessionId, seedHashHex);
      await this.deps.downloadPlan.setBlockHashes(hashes);
    }
    const latest = await this.deps.downloadPlan.snapshot();
    if (latest.stopRequested) {
      await this.closeStoppedSharedPool(sessionId, quote, stream);
      return;
    }
    const allBlockHashes = latest.blockHashesHex ?? [];
    if (latest.totalBlockCount !== null && latest.completedBlockCount === latest.totalBlockCount) {
      await this.commitAndCloseSharedFile(sessionId, quote, allBlockHashes, latest.completedBlockCount, stream);
      return;
    }
    // 该下载路径每次授权领取一个 Block。
    // 卖方报价是上限，不是买方必须凑满的批次；Seed 已走独立授权。
    const nextHashes = await this.deps.downloadPlan.claimNextBlocks(sessionId, this.deps.selectionPriority, Math.min(quote.terms.maxBlocksPerBatch, 1));
    if ((await this.deps.downloadPlan.snapshot()).stopRequested) {
      await this.closeStoppedSharedPool(sessionId, quote, stream);
      return;
    }
    if (nextHashes.length === 0) {
      const ownPool = latest.pools.find((pool) => pool.sessionId === sessionId);
      const blockBudgetLeft = ownPool
        ? BigInt(ownPool.blockBudgetSatoshis) - BigInt(ownPool.blockCommittedSatoshis)
        : 0n;
      if (ownPool && !ownPool.closed && !ownPool.inFlightBlockHashHex
        && blockBudgetLeft < (quote.terms.tailPriceSatoshis < quote.terms.fullBlockPriceSatoshis ? quote.terms.tailPriceSatoshis : quote.terms.fullBlockPriceSatoshis)
        && latest.completedBlockCount < (latest.totalBlockCount ?? 0)) {
        let record = await this.requiredSession(sessionId);
        if (record.phase === "funded") {
          record = await this.deps.sessions.update(sessionId, record.revision, { phase: "close-required" }, this.deps.nowMs());
        }
        try {
          await this.prepareAndSendClose(sessionId, latest.completedBlockCount, latest.totalBlockCount ?? 0, stream);
        } catch (error) {
          const message = error instanceof Error ? error.message : "关池请求准备失败";
          this.progress(sessionId, "closing-pool", this.readOpeningAmount(sessionId), latest.completedBlockCount,
            latest.totalBlockCount, `本池预算已用完；关池回收尚未完成：${message}`);
        }
        return;
      }
      this.progress(sessionId, "requesting-blocks", this.readOpeningAmount(sessionId), latest.completedBlockCount,
        latest.totalBlockCount, "等待其他费用池完成已认领 Block，或等待本池预算可用");
      return;
    }
    const totalBlocks = allBlockHashes.length;
    this.progress(sessionId, "requesting-blocks", this.readOpeningAmount(sessionId), latest.completedBlockCount, totalBlocks,
      `正在请求文件块批次（${nextHashes.length} 块，已完成 ${latest.completedBlockCount}/${allBlockHashes.length}）`);
    await this.prepareAndSendRequest({ sessionId, contentHashes: nextHashes.map(hexToBytes), seed: seedBytes, stream });
    this.deps.onDownloadPlanChanged?.();
  }

  /** 内核驱动模式：宿主按内核 close 意图请求关池；不自行决定何时关闭。 */
  async closeDispatchedPool(input: { sessionId: string; stream: BitfsBuyerStream }): Promise<void> {
    await this.serial(input.sessionId, async () => {
      const record = await this.requiredSession(input.sessionId);
      const quote = inspectFileQuoteEvidence(await this.requiredEvidence(input.sessionId, "kind1-quote"));
      const totalBlocks = await this.totalBlocksForProgress(input.sessionId, bytesToHex(quote.terms.seedHash), quote.terms.fileSizeBytes);
      if (record.phase === "funded") {
        await this.deps.sessions.update(input.sessionId, record.revision, { phase: "close-required" }, this.deps.nowMs());
      }
      await this.prepareAndSendClose(input.sessionId, await this.countCompletedBlocks(), totalBlocks ?? 0, input.stream);
    });
  }

  private async closeStoppedSharedPool(
    sessionId: string,
    quote: ReturnType<typeof acceptBuyerQuote>,
    stream: BitfsBuyerStream,
  ): Promise<void> {
    let record = await this.requiredSession(sessionId);
    if (record.phase === "funded") {
      for (const required of ["kind2-opening-request", "kind3-opening-response", "funding-transaction"] as const) {
        if (!record.evidence.includes(required) || !(await this.deps.sessions.getEvidence(sessionId, required))) {
          throw new Error("取消共享下载时费用池证据不完整；资金仍保持保护状态");
        }
      }
      record = await this.deps.sessions.update(sessionId, record.revision, {
        phase: "cancel-closing-pool",
        pendingTxid: undefined,
        pendingAuthorizationId: undefined,
      }, this.deps.nowMs());
    }
    if (record.phase !== "cancel-closing-pool" && record.phase !== "cancel-close-unknown") return;
    const totalBlocks = await this.totalBlocksForProgress(sessionId, bytesToHex(quote.terms.seedHash), quote.terms.fileSizeBytes);
    const verifiedBlocks = await this.countCompletedBlocks();
    try {
      await this.prepareAndSendClose(sessionId, verifiedBlocks, totalBlocks ?? 0, stream);
    } catch (error) {
      const latest = await this.requiredSession(sessionId);
      if (latest.evidence.includes("kind12-close-request")) {
        if (latest.phase === "cancel-closing-pool") {
          await this.deps.sessions.update(sessionId, latest.revision, { phase: "cancel-close-unknown" }, this.deps.nowMs());
        }
        const message = error instanceof Error ? error.message : "关池请求准备失败";
        this.progress(sessionId, "cancel-unknown", this.readOpeningAmount(sessionId), verifiedBlocks, totalBlocks,
          `整文件取消已暂停新内容；费用池回收尚未确认：${message}`);
        return;
      }
      throw error;
    }
  }

  private async commitAndCloseSharedFile(
    sessionId: string,
    quote: ReturnType<typeof acceptBuyerQuote>,
    uniqueBlockHashes: readonly string[],
    completedBlockCount: number,
    stream: BitfsBuyerStream,
  ): Promise<void> {
    const seedHashHex = bytesToHex(quote.terms.seedHash);
    const orderedBlockHashes = await this.getAllBlockHashes(sessionId, seedHashHex);
    let record = await this.requiredSession(sessionId);
    if (record.phase === "funded") {
      record = await this.deps.sessions.update(sessionId, record.revision, { phase: "content-committing" }, this.deps.nowMs());
    }
    this.progress(sessionId, "content-committing", this.readOpeningAmount(sessionId), completedBlockCount, uniqueBlockHashes.length,
      "所有唯一 Block 均已付款，正在写入本地文件");
    await this.commitStagedFile(sessionId, seedHashHex, orderedBlockHashes);
    record = await this.requiredSession(sessionId);
    if (record.phase === "content-committing") {
      record = await this.deps.sessions.update(sessionId, record.revision, { phase: "close-required", pendingTxid: undefined }, this.deps.nowMs());
    }
    try { await this.deps.onContentCommitted?.(seedHashHex); } catch { /* 文件已保存；索引刷新不阻止关池。 */ }
    const totalBlockCount = orderedBlockHashes.length;
    await this.prepareAndSendClose(sessionId, completedBlockCount, totalBlockCount, stream);
    this.deps.onDownloadPlanChanged?.();
  }

  private async deliveryTime(sessionId: string, id: string): Promise<number> {
    const saved = await this.deps.sessions.getEvidence(sessionId, `delivery-verified-at-${id}`);
    return saved ? Number(new TextDecoder().decode(saved)) : this.deps.nowMs();
  }

  private async saveVerification(sessionId: string, id: string, at: number): Promise<void> {
    const record = await this.requiredSession(sessionId);
    const name = `delivery-verified-at-${id}` as const;
    if (!record.evidence.includes(name)) await this.deps.sessions.putEvidence(sessionId, record.revision, name,
      new TextEncoder().encode(String(at)), this.deps.nowMs());
  }

  private async handleContentDelivery(sessionId: string, _kind: WireKind, rawKind6: Uint8Array, stream: BitfsBuyerStream): Promise<void> {
    const contentReceivedAtMs = monotonicNowMs();
    let record = await this.requiredSession(sessionId);
    // The reference only locates evidence. Replay requires an exact byte match.
    const reference = inspectPoolArtifactReference(rawKind6).paymentAuthorizationID;
    if (!reference) throw new Error("Kind 6 缺少付款授权编号");
    const priorAuthorizationId = bytesToHex(reference);
    if (record.evidence.includes(`kind6-content-delivery-${priorAuthorizationId}`)) {
      const priorRaw = await this.requiredEvidence(sessionId, `kind6-content-delivery-${priorAuthorizationId}`);
      if (!equal(priorRaw, rawKind6)) throw new Error("BitFS Kind 6 与已保存交付不一致");
      const priorPayment = await this.deps.sessions.getEvidence(sessionId, `kind7-payment-update-${priorAuthorizationId}`);
      if (priorPayment && priorAuthorizationId !== record.pendingAuthorizationId) {
        await stream.send(priorPayment);
        return;
      }
      if (record.phase === "completed") return;
      if (!record.pendingAuthorizationId && record.evidence.includes(`delivery-verified-at-${priorAuthorizationId}`)) return;
      if (priorAuthorizationId !== record.pendingAuthorizationId) {
        throw new Error("历史 Kind 6 缺少已保存 Kind 7，不能覆盖当前付款授权");
      }
    }
    const authorizationId = record.pendingAuthorizationId;
    if (!authorizationId) throw new Error("收到 Kind 6，但当前会话没有待验收的 Kind 5");
    const requestName = `kind5-content-request-${authorizationId}` as const;
    const deliveryName = `kind6-content-delivery-${authorizationId}` as const;
    const paymentName = `kind7-payment-update-${authorizationId}` as const;
    const savedPayment = await this.deps.sessions.getEvidence(sessionId, paymentName);
    const savedDelivery = await this.deps.sessions.getEvidence(sessionId, deliveryName);
    if (savedPayment) {
      if (!savedDelivery || !equal(savedDelivery, rawKind6)) throw new Error("同一内容授权收到不同 Kind 6，已拒绝替换已验货证据");
    }
    this.assertDownloadPlan(record);
    const rawKind5 = await this.requiredEvidence(sessionId, requestName);
    const quoteRaw = await readBitfsRequestQuote(this.deps.sessions, sessionId, authorizationId);
    // 统一零额路径：已保存 Kind 5 不带付款授权时走无池验货/暂存/入库，
    // 与带池路径共用证据命名、计划完成、调度通知与提交流程。
    const unifiedPeek = decodeContentRequest(decodeSignedContentRequest(rawKind5).paymentAuthorizationCBOR);
    if (!unifiedPeek.paymentAuthorization && !unifiedPeek.legacy) {
      await this.handlePoolLessDelivery({
        sessionId, authorizationId, quoteRaw, rawKind5, rawKind6: rawKind6, unified: unifiedPeek
      });
      return;
    }
    const pool = await this.readCurrentPool(sessionId, savedPayment ? authorizationId : undefined);
    const verifiedAt = await this.deliveryTime(sessionId, authorizationId);
    const kind5Summary = await this.inspectKind5({ quoteRaw, pool, rawKind5, verifiedAt });
    if (kind5Summary.authorizationIdHex !== authorizationId) throw new Error("Kind 5 授权编号与会话待处理编号不一致");
    const quote = acceptBuyerQuote(bitfsWorkflowFacts(verifiedAt), quoteRaw);
    const seedHashHex = bytesToHex(quote.terms.seedHash);
    const needsStagedSeed = kind5Summary.contentHashes.some((hash) => bytesToHex(hash) !== seedHashHex);
    const seedStaged = needsStagedSeed ? await this.readStagedSeed(sessionId) : undefined;
    const evidence = {
      authorization: { rawKind1: quoteRaw, rawKind5 },
      pool,
      deliveryRaw: rawKind6,
      ...(needsStagedSeed && seedStaged ? { seed: seedStaged } : {}),
    };
    const result = await verifyContentDelivery(await this.facts(verifiedAt), evidence);
    this.deps.assertCurrentContext();
    if (!savedDelivery) await this.deps.sessions.putEvidence(sessionId, record.revision, deliveryName, rawKind6, this.deps.nowMs());
    await this.saveVerification(sessionId, authorizationId, verifiedAt);
    const expectedPayloads = kind5Summary.contentHashes;
    if (result.payloads.length !== expectedPayloads.length) throw new Error("Kind 6 payload 数量与 Kind 5 不一致");
    const effectiveBlockBytes = expectedPayloads.reduce((sum, hash, index) =>
      bytesToHex(hash) === seedHashHex ? sum : sum + (result.payloads[index]?.byteLength ?? 0), 0);
    const requestStartedAtMs = this.contentRequestStartedAtMs.get(sessionId);
    const deliveryElapsedMs = requestStartedAtMs === undefined
      ? undefined
      : Math.max(1, Math.round(contentReceivedAtMs - requestStartedAtMs));
    for (let index = 0; index < result.payloads.length; index += 1) {
      const hashHex = bytesToHex(expectedPayloads[index]!);
      await this.stageBytes(sessionId, hashHex === seedHashHex ? undefined : hashHex, result.payloads[index]!);
    }
    const payment = savedPayment ?? (await preparePayment(await this.facts(), { ...evidence, verified: result }, createJournaledBitfsBuyerSigner({
      sessions: this.deps.sessions,
      sessionId,
      signer: this.deps.signer,
      family: "kind7-payment",
      authorizationIdHex: authorizationId,
      assertCurrentContext: this.deps.assertCurrentContext,
      nowMs: this.deps.nowMs,
      onError: this.deps.onSignerError,
    }))).bytes();
    record = await this.requiredSession(sessionId);
    if (!savedPayment) record = await this.deps.sessions.putEvidence(sessionId, record.revision, paymentName, payment, this.deps.nowMs());

    const allBlockHashes = await this.getAllBlockHashes(sessionId, seedHashHex);
    const beforePayment = await this.countCompletedBlocks();
    this.deps.assertCurrentContext();
    await stream.send(payment);
    this.progress(sessionId, "payment-unknown", this.readOpeningAmount(sessionId), beforePayment, allBlockHashes.length, "已发送买方付款签名，继续池内递进");
    const settlement = await this.completeSharedPayment({ sessionId, quote, summary: kind5Summary, pool });
    if (this.deps.dispatchMode) {
      const endedAt = contentReceivedAtMs;
      const startedAt = deliveryElapsedMs !== undefined ? Math.max(1, endedAt - deliveryElapsedMs) : Math.max(1, endedAt - 1);
      await this.deps.onDispatchedDelivery?.({
        sessionId, contentIds: settlement.contentIds, accepted: settlement.contentIds,
        paidSatoshis: settlement.paidSatoshis, acceptedBlockBytes: effectiveBlockBytes, startedAt, endedAt,
      });
    }
    const downloadPlan = await this.deps.downloadPlan.snapshot();
    const completedBlockCount = downloadPlan.completedBlockCount;
    const fileReady = downloadPlan.totalBlockCount !== null && completedBlockCount === downloadPlan.totalBlockCount;
    this.contentRequestStartedAtMs.delete(sessionId);
    if (effectiveBlockBytes > 0 && deliveryElapsedMs !== undefined
      && Number.isSafeInteger(effectiveBlockBytes) && Number.isSafeInteger(deliveryElapsedMs)) {
      try {
        await this.deps.onVerifiedDelivery?.({
          sessionId,
          authorizationIdHex: authorizationId,
          effectiveBlockBytes,
          elapsedMs: deliveryElapsedMs,
        });
      } catch {
        // 速度只影响后续卖家排序；样本写入失败不回滚已签付款。
      }
    }
    // DataChannel 有序：卖方处理本轮 Kind 7 后才会收到下一轮 Kind 5 或关池 Kind 12。
    record = (await this.deps.sessions.get(sessionId)) ?? record;
    if (fileReady) {
      record = await this.deps.sessions.update(sessionId, record.revision, {
        phase: "content-committing",
        pendingTxid: undefined,
        pendingAuthorizationId: undefined,
      }, this.deps.nowMs());
      this.progress(sessionId, "content-committing", this.readOpeningAmount(sessionId), completedBlockCount, allBlockHashes.length, "所有块已验货并签署付款，正在提交本地文件");
      await this.commitStagedFile(sessionId, seedHashHex, allBlockHashes);
      record = (await this.deps.sessions.get(sessionId)) ?? record;
      record = await this.deps.sessions.update(sessionId, record.revision, { phase: "close-required", pendingTxid: undefined }, this.deps.nowMs());
      try { await this.deps.onContentCommitted?.(seedHashHex); } catch { /* 文件已提交；索引刷新失败不应阻止关池。 */ }
      // 完成事实已通过onDispatchedDelivery反馈，只有策略器能决定关哪些池。
      if (this.deps.dispatchMode) return;
      try {
        await this.prepareAndSendClose(sessionId, completedBlockCount, allBlockHashes.length, stream);
        this.deps.onDownloadPlanChanged?.();
      } catch (error) {
        const message = error instanceof Error ? error.message : "关池请求准备失败";
        this.progress(sessionId, "closing-pool", this.readOpeningAmount(sessionId), completedBlockCount, allBlockHashes.length, `文件已保存；关池尚未完成，费用池仍受保护：${message}`);
      }
      return;
    }
    await this.deps.sessions.update(sessionId, record.revision, {
      phase: "funded",
      pendingTxid: undefined,
      pendingAuthorizationId: undefined,
    }, this.deps.nowMs());
    await this.continueSharedFundedPool(sessionId, quote, stream);
  }

  private async prepareAndSendClose(sessionId: string, verifiedBlockCount: number, totalBlockCount: number, stream: BitfsBuyerStream): Promise<void> {
    let record = await this.requiredSession(sessionId);
    const current = await this.readCurrentPoolState(sessionId);
    const bindingBytes = encodeBitfsBuyerCloseBinding({
      authorizationIdHex: current.authorizationIdHex,
      paymentSequence: current.paymentSequence,
      sellerAmountSatoshis: current.sellerAmountSatoshis,
    });
    const bindingName = "kind12-close-binding" as const;
    const savedBinding = await this.deps.sessions.getEvidence(sessionId, bindingName);
    if (savedBinding && !equal(savedBinding, bindingBytes)) {
      throw new Error("BitFS 关池请求已绑定另一组本地 Kind 5/7 状态");
    }
    if (!savedBinding) {
      record = await this.deps.sessions.putEvidence(sessionId, record.revision, bindingName, bindingBytes, this.deps.nowMs());
    }
    let rawKind12 = await this.deps.sessions.getEvidence(sessionId, "kind12-close-request");
    if (!rawKind12) {
      rawKind12 = (await prepareBuyerCloseArtifact(await this.facts(), {
        pool: current.pool,
        targetSellerAmountSatoshis: current.sellerAmountSatoshis,
      }, createJournaledBitfsBuyerSigner({
        sessions: this.deps.sessions,
        sessionId,
        signer: this.deps.signer,
        family: "kind12-close",
        assertCurrentContext: this.deps.assertCurrentContext,
        nowMs: this.deps.nowMs,
        onError: this.deps.onSignerError,
      }))).bytes();
      this.deps.assertCurrentContext();
      record = (await this.deps.sessions.get(sessionId)) ?? record;
      record = await this.deps.sessions.putEvidence(sessionId, record.revision, "kind12-close-request", rawKind12, this.deps.nowMs());
    } else if (!record.evidence.includes("kind12-close-request")) {
      record = await this.deps.sessions.putEvidence(sessionId, record.revision, "kind12-close-request", rawKind12, this.deps.nowMs());
    }
    if (record.phase === "cancel-closing-pool") {
      record = await this.deps.sessions.update(sessionId, record.revision, { phase: "cancel-close-unknown" }, this.deps.nowMs());
    }
    const cancelling = record.phase === "cancel-closing-pool" || record.phase === "cancel-close-unknown";
    if (!cancelling && record.phase !== "close-requested" && record.phase !== "close-unknown" && record.phase !== "completed") {
      record = await this.deps.sessions.update(sessionId, record.revision, {
        phase: "close-requested",
        pendingAuthorizationId: undefined,
      }, this.deps.nowMs());
    }
    this.deps.assertCurrentContext();
    await stream.send(rawKind12);
    this.progress(sessionId, cancelling ? "cancelling-pool" : "closing-pool", this.readOpeningAmount(sessionId), verifiedBlockCount, totalBlockCount,
      cancelling ? "已发送取消关池请求，等待卖方签署并确认余款回收" : "文件已写入本地，正在协商关闭费用池并收回余款");
  }

  private async handleCloseResponse(sessionId: string, rawKind13: Uint8Array, _stream: BitfsBuyerStream): Promise<void> {
    let record = await this.requiredSession(sessionId);
    if (!record.evidence.includes("kind12-close-request")) throw new Error("收到 Kind 13，但买方尚未发送 Kind 12 关池请求");
    const savedResponse = await this.deps.sessions.getEvidence(sessionId, "kind13-close-response");
    if (savedResponse && !equal(savedResponse, rawKind13)) throw new Error("同一 BitFS 会话收到不同 Kind 13，已拒绝替换关池交易");
    const current = await this.readCurrentPoolState(sessionId);
    const savedBinding = await this.deps.sessions.getEvidence(sessionId, "kind12-close-binding");
    const binding = savedBinding === undefined ? undefined : parseBitfsBuyerCloseBinding(savedBinding);
    const expectedSequence = binding?.paymentSequence ?? current.paymentSequence;
    const expectedAmount = binding === undefined ? current.sellerAmountSatoshis : BigInt(binding.sellerAmountSatoshis);
    if (binding !== undefined
      && (binding.paymentSequence !== current.paymentSequence
        || binding.sellerAmountSatoshis !== current.sellerAmountSatoshis.toString(10)
        || binding.authorizationIdHex !== (current.authorizationIdHex ?? null))) {
      throw new Error("BitFS 关池回执绑定与当前 Kind 5/7 状态不一致");
    }
    const requestRaw = await this.requiredEvidence(sessionId, "kind12-close-request");
    const closeTransaction = await verifyBuyerCompletedCloseArtifact({ pool: current.pool, responseRaw: rawKind13, requestRaw });
    await assertBitfsBuyerCloseBinding({
      pool: current.pool,
      closeTransactionRaw: closeTransaction,
      paymentSequence: expectedSequence,
      sellerAmountSatoshis: expectedAmount,
    });
    this.deps.assertCurrentContext();
    if (!record.evidence.includes("kind13-close-response")) {
      record = await this.deps.sessions.putEvidence(sessionId, record.revision, "kind13-close-response", rawKind13, this.deps.nowMs());
    }
    const savedClose = await this.deps.sessions.getEvidence(sessionId, "close-transaction");
    if (savedClose && !equal(savedClose, closeTransaction)) throw new Error("同一 BitFS 关池响应对应不同完整交易");
    if (!record.evidence.includes("close-transaction")) {
      record = await this.deps.sessions.putEvidence(sessionId, record.revision, "close-transaction", closeTransaction, this.deps.nowMs());
    }
    const txid = bitfsTxidHex(closeTransaction);
    record = (await this.deps.sessions.get(sessionId)) ?? record;
    const cancelling = record.phase === "cancel-closing-pool" || record.phase === "cancel-close-unknown";
    const pendingPhase = cancelling ? "cancel-close-unknown" : "close-unknown";
    if (record.phase !== "completed" && record.phase !== "cancelled" && (record.phase !== pendingPhase || record.pendingTxid !== txid)) {
      record = await this.deps.sessions.update(sessionId, record.revision, { phase: pendingPhase, pendingTxid: txid }, this.deps.nowMs());
    }
    const quote = inspectFileQuoteEvidence(await this.requiredEvidence(sessionId, "kind1-quote"));
    const blockCount = await this.totalBlocksForProgress(sessionId, bytesToHex(quote.terms.seedHash), quote.terms.fileSizeBytes);
    const verifiedBlockCount = await this.countCompletedBlocks();
    this.deps.assertCurrentContext();
    const result = await this.deps.task.submitOrReconcilePoolRecovery(sessionId);
    this.deps.assertCurrentContext();
    if (result.closed) {
      const latest = await this.requiredSession(sessionId);
      if (latest.evidence.includes("download-plan")) await this.deps.downloadPlan.closePool(sessionId);
      await this.deps.onPoolClosed?.({ sessionId });
      this.progress(sessionId, cancelling ? "cancelled" : "completed", this.readOpeningAmount(sessionId), verifiedBlockCount, blockCount,
        cancelling ? "购买已取消，费用池已关闭且余款已收回" : "费用池已关闭且余款已收回");
      return;
    }
    this.progress(sessionId, cancelling ? "cancel-unknown" : "close-unknown", this.readOpeningAmount(sessionId), verifiedBlockCount, blockCount,
      "关池结果待处理，已保存原付款与关池证据");
  }

  private async prepareAndSendRequest(input: { sessionId: string; quoteRaw?: Uint8Array; contentHashes: Uint8Array[]; seed?: Uint8Array; stream: BitfsBuyerStream; poolLess?: boolean }): Promise<void> {
    this.deps.assertCurrentContext();
    const quoteRaw = input.quoteRaw ?? await this.requiredEvidence(input.sessionId, "kind1-quote");
    const quote = acceptBuyerQuote(bitfsWorkflowFacts(this.deps.nowMs()), quoteRaw);
    const pool = input.poolLess ? undefined : await this.readCurrentPool(input.sessionId);
    const nowSeconds = BigInt(Math.floor(this.deps.nowMs() / 1_000));
    const expiry = quote.terms.quoteExpiresAtUnixSeconds;
    const deliveryDeadline = nowSeconds + 60n < expiry ? nowSeconds + 60n : expiry;
    if (deliveryDeadline <= nowSeconds) throw new Error("卖方报价已过期，BitFS 不会继续签署付款授权");
    const requestSigner = input.poolLess ? this.deps.signer : createJournaledBitfsBuyerSigner({
      sessions: this.deps.sessions,
      sessionId: input.sessionId,
      signer: this.deps.signer,
      family: "kind5",
      assertCurrentContext: this.deps.assertCurrentContext,
      nowMs: this.deps.nowMs,
      onError: this.deps.onSignerError,
    });
    const facts = pool ? await this.facts() : bitfsWorkflowFacts(this.deps.nowMs());
    const prepared = await prepareBuyerContentRequest(facts, {
      quoteRaw,
      ...(pool === undefined ? {} : { pool }),
      contentHashes: input.contentHashes,
      deliveryDeadline,
      ...(input.seed === undefined ? {} : { seed: input.seed }),
    }, requestSigner);
    let latestRecord = await this.requiredSession(input.sessionId);
    const summary = await inspectBuyerContentRequest(facts, {
      quoteRaw,
      ...(pool === undefined ? {} : { pool }),
      requestRaw: prepared.outbound.bytes(),
      ...(input.seed === undefined ? {} : { seed: input.seed }),
    });
    const authorizationIdHex = bytesToHex(summary.contentRequestId);
    latestRecord = await this.deps.sessions.putEvidence(input.sessionId, latestRecord.revision,
      `kind1-request-quote-${authorizationIdHex}`, quoteRaw, this.deps.nowMs());
    const name = `kind5-content-request-${authorizationIdHex}` as const;
    const latest = await this.deps.sessions.putEvidence(input.sessionId, latestRecord.revision, name, prepared.outbound.bytes(), this.deps.nowMs());
    const updated = await this.deps.sessions.update(input.sessionId, latest.revision, {
      phase: "request-prepared",
      pendingAuthorizationId: authorizationIdHex,
      deadlineUnixSeconds: deliveryDeadline.toString(10),
    }, this.deps.nowMs());
    this.deps.assertCurrentContext();
    this.contentRequestStartedAtMs.set(input.sessionId, monotonicNowMs());
    await input.stream.send(prepared.outbound.bytes());
    const progress = await this.progressForSession(input.sessionId);
    this.deps.onProgress({ ...progress, phase: "requesting-blocks", message: "已发送内容请求，等待卖方交付" });
    void updated;
  }

  private async readCurrentPoolState(sessionId: string, excludeAuthorizationId?: string): Promise<BitfsBuyerLocalPaymentState> {
    const record = await this.requiredSession(sessionId);
    const paymentIds = record.evidence
      .filter((name) => name.startsWith("kind7-payment-update-"))
      .map((name) => name.slice("kind7-payment-update-".length));
    const paymentIdSet = new Set(paymentIds);
    const legacyCount = record.evidence.filter((name) => name.startsWith("latest-payment-transaction-")).length;
    const cached = excludeAuthorizationId === undefined ? this.poolStateCache.get(sessionId) : undefined;
    if (cached && legacyCount === cached.legacyCount
      && cached.paymentIds.size <= paymentIds.length
      && [...cached.paymentIds].every((id) => paymentIdSet.has(id))) {
      const newIds = paymentIds.filter((id) => !cached.paymentIds.has(id));
      if (newIds.length === 0) return cached.state;
      if (newIds.length === 1) {
        const authorizationIdHex = newIds[0]!;
        const rawKind5 = await this.requiredEvidence(sessionId, `kind5-content-request-${authorizationIdHex}`);
        const rawKind7 = await this.requiredEvidence(sessionId, `kind7-payment-update-${authorizationIdHex}`);
        const payment = { rawKind5, rawKind7 };
        const inspected = await inspectBuyerPool({ ...cached.openingPool, latestBuyerPayment: payment });
        if (inspected.paymentSequence !== cached.state.paymentSequence + 1
          || inspected.sellerAmountSatoshis < cached.state.sellerAmountSatoshis) {
          throw new Error("BitFS 买方付款日志序号不连续或累计金额倒退");
        }
        const state: BitfsBuyerLocalPaymentState = {
          pool: { ...cached.openingPool, latestBuyerPayment: payment },
          paymentSequence: inspected.paymentSequence,
          sellerAmountSatoshis: inspected.sellerAmountSatoshis,
          authorizationIdHex,
          source: "local",
        };
        cached.paymentIds.add(authorizationIdHex);
        cached.state = state;
        return state;
      }
    }
    const rawKind2 = await this.requiredEvidence(sessionId, "kind2-opening-request");
    const rawKind3 = await this.requiredEvidence(sessionId, "kind3-opening-response");
    const fundingRaw = await this.requiredEvidence(sessionId, "funding-transaction");
    const completed = await completeBuyerOpening({ rawKind2, rawKind3: new Uint8Array(), fundingTransactionRaw: fundingRaw }, rawKind3);
    const state = await readBitfsBuyerLocalPaymentState({
      sessions: this.deps.sessions,
      session: record,
      completedOpening: completed.pool,
      ...(excludeAuthorizationId === undefined ? {} : { excludeAuthorizationId }),
      includeLegacyPaymentEvidence: true,
    });
    if (excludeAuthorizationId === undefined) {
      this.poolStateCache.set(sessionId, {
        state,
        openingPool: completed.pool,
        paymentIds: new Set(paymentIds),
        legacyCount,
      });
    }
    return state;
  }

  private async readCurrentPool(sessionId: string, excludeAuthorizationId?: string): Promise<BuyerPoolEvidence> {
    return (await this.readCurrentPoolState(sessionId, excludeAuthorizationId)).pool;
  }

  private async inspectKind5(input: { quoteRaw: Uint8Array; pool: BuyerPoolEvidence; rawKind5: Uint8Array; verifiedAt?: number }): Promise<{
    authorizationIdHex: string;
    contentHashes: Uint8Array[];
    paymentSequence: number;
    sellerAmountAfterSatoshis: string;
  }> {
    const summary = await inspectBuyerContentRequest(await this.facts(input.verifiedAt), {
      quoteRaw: input.quoteRaw,
      pool: input.pool,
      requestRaw: input.rawKind5,
    });
    if (summary.paymentSequence === undefined || summary.sellerAmountAfterSatoshis === undefined) {
      throw new Error("BitFS 带授权请求缺少付款序号或累计金额");
    }
    return {
      authorizationIdHex: bytesToHex(summary.contentRequestId),
      contentHashes: summary.contentHashes.map((hash) => hash.slice()),
      paymentSequence: summary.paymentSequence,
      sellerAmountAfterSatoshis: summary.sellerAmountAfterSatoshis.toString(10),
    };
  }

  private async commitStagedFile(sessionId: string, seedHashHex: string, blockHashes: readonly string[]): Promise<void> {
    const manifest = parseBitfsBuyerPurchaseManifest(await this.requiredEvidence(sessionId, "purchase-manifest"), seedHashHex);
    const seedBytes = await this.readStagedSeed(sessionId);
    const availableHashes = new Set(blockHashes);
    await this.deps.commitContent({
      sessionId, seedHashHex, manifest, seedBytes, blockHashes,
      readBlock: async hash => {
        if (!availableHashes.has(hash)) throw new Error("BitFS Block 不属于本次交付");
        const bytes = await this.readStagedBytes(sessionId, `blocks/${hash}.bin`);
        if (!bytes) throw new Error(`已验收的 BitFS 文件块暂存缺失：${hash}`);
        return bytes;
      },
    });
  }

  private async getAllBlockHashes(sessionId: string, seedHashHex: string): Promise<string[]> {
    const seedBytes = await this.readStagedSeed(sessionId);
    return readVerifiedSeed(seedHashHex, seedBytes);
  }

  /** 进度总数优先用 Seed 清单长度；Seed 未暂存且报价长度未知（0）时返回 null，不认定为空文件。 */
  private async totalBlocksForProgress(sessionId: string, seedHashHex: string, fileSizeBytes: bigint): Promise<number | null> {
    try {
      return (await this.getAllBlockHashes(sessionId, seedHashHex)).length;
    } catch {
      if (fileSizeBytes === 0n) return null;
      return Number((fileSizeBytes + 262_143n) / 262_144n);
    }
  }

  private async readStagedSeed(sessionId: string): Promise<Uint8Array> {
    const value = await this.readStagedBytes(sessionId, "seed.bin");
    if (!value) throw new Error("本地暂存中缺少已验签 BitFS Seed");
    return value;
  }

  private async stageBytes(sessionId: string, blockHashHex: string | undefined, bytes: Uint8Array): Promise<void> {
    const record = await this.requiredSession(sessionId);
    const relativePath = blockHashHex ? `blocks/${blockHashHex}.bin` : "seed.bin";
    const path = sharedStagingPath(record.seedHashHex, relativePath);
    await this.deps.contentStore.put(path, bytes);
  }

  private async readStagedBytes(sessionId: string, relativePath: string): Promise<Uint8Array | undefined> {
    const record = await this.requiredSession(sessionId);
    const path = sharedStagingPath(record.seedHashHex, relativePath);
    const item = await this.deps.contentStore.get(path);
    return item?.bytes.slice();
  }

  private async countCompletedBlocks(): Promise<number> {
    return (await this.deps.downloadPlan.snapshot()).completedBlockCount;
  }

  private async registerSharedPlanPool(sessionId: string, quote: ReturnType<typeof acceptBuyerQuote>, openingAmountSatoshis: string): Promise<void> {
    const raw = await this.requiredEvidence(sessionId, "download-plan");
    let value: unknown;
    try { value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)); }
    catch { throw new Error("BitFS 下载计划池预算证据损坏"); }
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("BitFS 下载计划池预算证据格式错误");
    const row = value as Record<string, unknown>;
    const expectedKeys = [
      "blockBudgetSatoshis", "contentBudgetSatoshis", "priority", "recentBytesPerSecond",
      "seedBudgetReserved", "seedBudgetSatoshis",
    ].sort().join(",");
    if (Object.keys(row).sort().join(",") !== expectedKeys
      || typeof row.contentBudgetSatoshis !== "string" || !/^(?:0|[1-9][0-9]*)$/u.test(row.contentBudgetSatoshis)
      || typeof row.seedBudgetSatoshis !== "string" || !/^(?:0|[1-9][0-9]*)$/u.test(row.seedBudgetSatoshis)
      || typeof row.blockBudgetSatoshis !== "string" || !/^(?:0|[1-9][0-9]*)$/u.test(row.blockBudgetSatoshis)
      || typeof row.seedBudgetReserved !== "boolean"
      || (row.priority !== "price" && row.priority !== "recent-speed")
      || (row.recentBytesPerSecond !== null && (typeof row.recentBytesPerSecond !== "string" || !/^(?:0|[1-9][0-9]*)$/u.test(row.recentBytesPerSecond)))) {
      throw new Error("BitFS 下载计划池预算证据字段无效");
    }
    const contentBudget = BigInt(row.contentBudgetSatoshis);
    const seedBudget = BigInt(row.seedBudgetSatoshis);
    const blockBudget = BigInt(row.blockBudgetSatoshis);
    if (seedBudget + blockBudget !== contentBudget
      || (row.seedBudgetReserved && seedBudget < quote.terms.seedPriceSatoshis)
      || (!row.seedBudgetReserved && seedBudget !== 0n)
      || (!row.seedBudgetReserved && blockBudget < (quote.terms.tailPriceSatoshis < quote.terms.fullBlockPriceSatoshis ? quote.terms.tailPriceSatoshis : quote.terms.fullBlockPriceSatoshis))
      || BigInt(openingAmountSatoshis) !== contentBudget + (this.poolFeeReserves.get(sessionId) ?? -1n)) {
      throw new Error("BitFS 下载计划预算与固定开池金额不一致");
    }
    const record = await this.requiredSession(sessionId);
    await this.deps.downloadPlan.registerPool({
      sessionId,
      sellerPublicKeyHex: record.counterpartyPublicKeyHex,
      fullBlockPriceSatoshis: quote.terms.fullBlockPriceSatoshis.toString(10),
      seedPriceSatoshis: quote.terms.seedPriceSatoshis.toString(10),
      contentBudgetSatoshis: contentBudget.toString(10),
      seedBudgetSatoshis: seedBudget.toString(10),
      seedBudgetReserved: row.seedBudgetReserved,
      blockBudgetSatoshis: blockBudget.toString(10),
      recentBytesPerSecond: row.recentBytesPerSecond as string | null,
    });
  }

  private async completeSharedPayment(input: {
    sessionId: string;
    quote: Pick<ReturnType<typeof inspectFileQuoteEvidence>, "terms">;
    summary: { contentHashes: Uint8Array[]; paymentSequence: number; sellerAmountAfterSatoshis: string };
    pool: BuyerPoolEvidence;
  }): Promise<{ contentIds: string[]; paidSatoshis: string }> {
    // 重启后设置可能改变；已持久化的旧批次仍按协议上限完成。
    if (input.summary.contentHashes.length < 1 || input.summary.contentHashes.length > MAX_CONTENT_BATCH_ITEMS) {
      throw new Error("BitFS 共享计划付款批次块数无效");
    }
    const priorState = await inspectBuyerPool(input.pool);
    if (priorState.paymentSequence + 1 !== input.summary.paymentSequence) throw new Error("BitFS 共享计划付款序号未紧接本地上一状态");
    const priorSellerAmount = priorState.sellerAmountSatoshis;
    const paid = BigInt(input.summary.sellerAmountAfterSatoshis) - priorSellerAmount;
    if (paid <= 0n) throw new Error("BitFS 共享计划本轮已签付款金额无效");
    const hashes = input.summary.contentHashes.map(bytesToHex);
    if (new Set(hashes).size !== hashes.length) throw new Error("BitFS 共享计划付款批次含重复内容 Hash");
    const hashHex = hashes[0]!;
    const seedHashHex = bytesToHex(input.quote.terms.seedHash);
    if (hashHex === seedHashHex) {
      if (hashes.length !== 1) throw new Error("BitFS Seed 必须单独验收付款");
      await this.deps.downloadPlan.completeSeed(input.sessionId, paid.toString(10));
      const blockHashes = await this.getAllBlockHashes(input.sessionId, seedHashHex);
      await this.deps.downloadPlan.setBlockHashes(blockHashes);
    } else {
      if (hashes.includes(seedHashHex)) throw new Error("BitFS Block 批次不能混入 Seed");
      const seed = await this.readStagedSeed(input.sessionId);
      // 协议已核对本批归属与总价，账本只按末项键分摊已确认的付款。
      const tail = bytesToHex(seed.subarray(-32));
      const prices = hashes.map(hash => hash === tail
        ? input.quote.terms.tailPriceSatoshis : input.quote.terms.fullBlockPriceSatoshis);
      if (prices.reduce((sum, price) => sum + price, 0n) !== paid) {
        throw new Error("BitFS 批次付款增量与各 Block 报价之和不一致");
      }
      await this.deps.downloadPlan.completeBlocks(input.sessionId, hashes.map((blockHashHex, index) => ({
        blockHashHex, paidSatoshis: prices[index]!.toString(10),
      })));
    }
    return { contentIds: hashes, paidSatoshis: paid.toString(10) };
  }

  private async markFailed(sessionId: string, amount: string, total: number | null, error: unknown): Promise<void> {
    const message = error instanceof Error ? error.message : "BitFS 买方流程失败";
    const record = await this.deps.sessions.get(sessionId);
    traceBitfs("buyer.protocol.markFailed.start", () => ({
      sessionId, amount, total, phase: record?.phase, evidence: record?.evidence,
      pendingTxid: record?.pendingTxid, pendingAuthorizationId: record?.pendingAuthorizationId,
      error, message,
    }));
    if (record && record.phase !== "failed") {
      await this.deps.sessions.update(sessionId, record.revision, { phase: "failed", failureCode: "buyer-purchase-failed", failureMessage: message.slice(0, 2048) }, this.deps.nowMs()).catch(() => undefined);
    }
    const failedRecord = await this.deps.sessions.get(sessionId);
    traceBitfs("buyer.protocol.markFailed.finish", () => ({
      sessionId, amount, total, phase: failedRecord?.phase,
      failureCode: failedRecord?.failureCode, failureMessage: failedRecord?.failureMessage,
      evidence: failedRecord?.evidence,
    }));
    // 先提交失败事件，再通知任务生命周期，避免读到旧阶段漏掉结束。
    this.progress(sessionId, "failed", amount, 0, total, message);
  }

  private async facts(verifiedAt?: number) {
    // 普通付款延续开池高度锁；每个步骤消费统一链高度读数，不用时钟推算。
    const height = await this.deps.blockHeight();
    this.deps.assertCurrentContext();
    return bitfsWorkflowFacts(verifiedAt ?? this.deps.nowMs(), height);
  }

  private async requiredSession(sessionId: string): Promise<BitfsSessionRecord> {
    const record = await this.deps.sessions.get(assertSessionId(sessionId));
    if (!record || record.role !== "buyer") throw new Error("BitFS 买方会话不存在");
    return record;
  }

  private assertDownloadPlan(record: BitfsSessionRecord): void {
    if (!record.evidence.includes("download-plan")) {
      throw Object.assign(new Error("BitFS 工作区缺少下载计划，无法续下。原会话仍可用于资金核对和结算。"), {
        code: "missing-download-plan",
      });
    }
  }

  private async requiredEvidence(sessionId: string, name: Parameters<BitfsSessionJournal["getEvidence"]>[1]): Promise<Uint8Array> {
    const value = await this.deps.sessions.getEvidence(sessionId, name);
    if (!value) throw new Error(`BitFS 买方会话证据缺失：${name}`);
    return value;
  }

  private readOpeningAmount(sessionId: string): string {
    const value = this.purchaseConfigs.get(sessionId)?.openingAmountSatoshis;
    if (value) return value;
    return "0";
  }

  private progress(sessionId: string, phase: BitfsBuyerPurchasePhase, amount: string, verified: number, total: number | null, message: string | null): void {
    this.deps.onProgress({ sessionId, phase, openingAmountSatoshis: amount, verifiedBlockCount: verified, totalBlockCount: total, message });
  }

  private snapshot(sessionId: string, phase: BitfsBuyerPurchasePhase, amount: string, verified: number, total: number | null, message: string | null): BitfsBuyerPurchaseProgress {
    return { sessionId, phase, openingAmountSatoshis: amount, verifiedBlockCount: verified, totalBlockCount: total, message };
  }

  private async serial(sessionId: string, action: () => Promise<void>): Promise<void> {
    if (this.deps.serialize) return this.deps.serialize(sessionId, action);
    const prior = this.locks.get(sessionId) ?? Promise.resolve();
    const next = prior.catch(() => undefined).then(action);
    this.locks.set(sessionId, next);
    try { await next; } finally { if (this.locks.get(sessionId) === next) this.locks.delete(sessionId); }
  }
}

function phaseFor(record: BitfsSessionRecord): BitfsBuyerPurchasePhase {
  if (record.phase === "completed") return "completed";
  if (record.phase === "cancelled") return "cancelled";
  if (record.phase === "cancel-opening") return "cancelling-opening";
  if (record.phase === "cancel-closing-pool") return "cancelling-pool";
  if (record.phase === "cancel-close-unknown") return "cancel-unknown";
  if (record.phase === "close-required") return "closing-pool";
  if (record.phase === "close-requested") return "closing-pool";
  if (record.phase === "close-unknown") return "close-unknown";
  if (record.phase === "funding-unknown") return "funding-unknown";
  if (record.phase === "funding-prepared" || record.phase === "opening-presign") return "funding";
  if (record.phase === "request-prepared" || record.phase === "delivery-verified") return "requesting-blocks";
  if (record.phase === "payment-unknown") return "payment-unknown";
  if (record.phase === "content-committing") return "content-committing";
  if (record.phase === "failed") return "failed";
  if (record.phase === "funded") return "requesting-seed";
  return "opening";
}

export function parseBitfsBuyerPurchaseManifest(bytes: Uint8Array, expectedSeedHashHex: string): BitfsBuyerPurchaseManifest {
  if (bytes.byteLength < 2 || bytes.byteLength > 2_048) throw new Error("BitFS 入库恢复清单大小无效");
  let value: unknown;
  try { value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); }
  catch { throw new Error("BitFS 入库恢复清单损坏"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("BitFS 入库恢复清单格式错误");
  const row = value as Record<string, unknown>;
  const keys = Object.keys(row).sort();
  if ((row.version === 1 ? keys.join(",") !== "fileSizeBytes,format,recommendedFilename,seedHashHex,version" : keys.join(",") !== "fileSizeBytes,format,mediaType,recommendedFilename,seedHashHex,version")
    || row.format !== PURCHASE_MANIFEST_FORMAT || (row.version !== 1 && row.version !== 2)
    || (row.version === 2 && (typeof row.mediaType !== "string" || row.mediaType.length > 255 || !/^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/u.test(row.mediaType)))
    || row.seedHashHex !== expectedSeedHashHex
    || typeof row.fileSizeBytes !== "string" || !/^(0|[1-9][0-9]*)$/u.test(row.fileSizeBytes)
    || BigInt(row.fileSizeBytes) > 0xffff_ffff_ffff_ffffn
    || typeof row.recommendedFilename !== "string") {
    throw new Error("BitFS 入库恢复清单字段无效");
  }
  const fileNameBytes = new TextEncoder().encode(row.recommendedFilename);
  if (fileNameBytes.byteLength < 1 || fileNameBytes.byteLength > 255
    || row.recommendedFilename === "." || row.recommendedFilename === ".."
    || row.recommendedFilename.includes("/") || row.recommendedFilename.includes("\\")
    || /[\u0000-\u001f\u007f-\u009f]/u.test(row.recommendedFilename)) {
    throw new Error("BitFS 入库恢复文件名无效");
  }
  return {
    format: PURCHASE_MANIFEST_FORMAT,
    version: row.version as 1 | 2,
    mediaType: row.version === 2 ? row.mediaType as string : "application/octet-stream",
    seedHashHex: expectedSeedHashHex,
    fileSizeBytes: row.fileSizeBytes,
    recommendedFilename: row.recommendedFilename,
  };
}

function sharedStagingPath(seedHashHex: string, relativePath: string): string {
  if (!/^[0-9a-f]{64}$/u.test(seedHashHex)) throw new TypeError("BitFS 共享暂存 Seed Hash 无效");
  if (!/^(?:seed\.bin|blocks\/[0-9a-f]{64}\.bin)$/u.test(relativePath)) throw new TypeError("BitFS 共享暂存文件路径无效");
  return `bitfs-staging/by-seed/${seedHashHex}/${relativePath}`;
}

function assertSessionId(value: string): string {
  if (!/^[0-9a-z][0-9a-z._-]{0,127}$/u.test(value)) throw new TypeError("BitFS 买方 session ID 无效");
  return value;
}

function hexToBytes(value: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})+$/u.test(value)) throw new TypeError("BitFS 字节 hex 无效");
  return Uint8Array.from(value.match(/../gu) ?? [], (part) => Number.parseInt(part, 16));
}

function bytesToHex(value: Uint8Array): string { return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join(""); }
function parseSatoshiAmount(value: string): bigint {
  if (!/^(?:0|[1-9][0-9]*)$/u.test(value)) throw new TypeError("BitFS 开池金额必须是十进制聪字符串");
  return BigInt(value);
}
function equal(left: Uint8Array, right: Uint8Array): boolean { return left.byteLength === right.byteLength && left.every((byte, index) => byte === right[index]); }
function monotonicNowMs(): number {
  const performanceNow = globalThis.performance?.now();
  return typeof performanceNow === "number" && Number.isFinite(performanceNow) ? performanceNow : Date.now();
}

/** 解析协议已验收的 Seed。每个 32 字节条目直接作为块键使用。 */
export async function readVerifiedSeed(_seedHashHex: string, seedBytes: Uint8Array): Promise<string[]> {
  if (seedBytes.length % 32 !== 0) throw new Error("BitFS Seed 清单长度无效");
  const hashes: string[] = [];
  for (let offset = 0; offset < seedBytes.length; offset += 32) {
    hashes.push(bytesToHex(seedBytes.subarray(offset, offset + 32)));
  }
  return hashes;
}
