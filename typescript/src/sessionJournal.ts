// BitFS 买卖会话的 Keymaster 自有状态机存储。
//
// 与 BitFSProtocol 的边界：SDK 只返回普通 evidence 和 exact bytes；本文件
// 记录应用进度、恢复 fence 和证据引用，不序列化 SDK 实例。

import { traceBitfs } from "./debug.js";
import type { BitfsStore } from "./ports.js";

const SESSION_FORMAT = "keymaster.bitfs-session";
const SESSION_VERSION = 1;
const SESSION_ID = /^[0-9a-z][0-9a-z._-]{0,127}$/u;
const HASH_HEX = /^[0-9a-f]{64}$/u;
const PUBLIC_KEY_HEX = /^(02|03)[0-9a-f]{64}$/u;
const RUNTIME_INSTANCE_ID = /^[0-9A-Za-z._-]{1,128}$/u;

/** 可持久化的买方阶段。 */
export type BitfsBuyerPhase =
  | "discovering"
  | "quote-selected"
  | "opening-presign"
  | "funding-prepared"
  | "funding-unknown"
  | "funded"
  | "request-prepared"
  | "delivery-verified"
  | "content-committing"
  | "payment-unknown"
  | "close-required"
  | "close-requested"
  | "close-unknown"
  /** 开池尚未由卖方 Kind 3 完成；取消流程正在释放未派发的资金预留。 */
  | "cancel-opening"
  /** 买方已持久化取消意图，正在发送或等待 Kind 13。 */
  | "cancel-closing-pool"
  /** 取消关池结果暂时未知；恢复时只能重用原关池交易。 */
  | "cancel-close-unknown"
  /** 费用池已关闭且余款已由账本确认回收。 */
  | "cancelled"
  /** 已按到期锁验证并固定买方退款交易。 */
  | "refund-ready"
  /** 到期退款交易的广播或链上观察结果尚未确定。 */
  | "refund-unknown"
  /** 到期退款已被观察，余款已由专款账本确认回收。 */
  | "refunded"
  | "completed"
  | "arbitration-retrieval"
  | "failed";

/** 可持久化的卖方阶段。 */
export type BitfsSellerPhase =
  | "quoted"
  | "opening-presigned"
  | "funded"
  | "delivery-prepared"
  | "payment-signing"
  | "payment-unknown"
  | "paid"
  | "close-unknown"
  | "closed"
  | "arbitration-prepared"
  | "arbitration-payment-unknown"
  | "failed";

/** 独立保存的 exact 报文/交易/证据字节的稳定名称。 */
type BitfsFixedEvidenceName =
  | "arbitration-endpoint" | "arbitration-sign-digest" | "arbitration-signature"
  | "kind1-quote"
  | "kind2-opening-request"
  | "kind3-opening-response"
  | "kind4-funding-delivery"
  | "kind5-content-request"
  | "kind6-content-delivery"
  | "kind7-payment-update"
  | "kind8-arbitration-request"
  | "kind9-arbitration-response"
  | "kind10-retrieval-request"
  | "kind11-retrieval-response"
  | "kind12-close-request"
  | "kind13-close-response"
  /** Kind 12 关池交易的签名摘要；存在摘要但缺签名时恢复路径禁止重签。 */
  | "kind12-close-sign-digest"
  /** Kind 12 关池交易已返回的卖方签名。 */
  | "kind12-close-signature"
  /** Kind 12 使用的最新本地 Kind 5/7 序号和累计金额绑定。 */
  | "kind12-close-binding"
  | "funding-transaction"
  /** 开池前固定金额、仲裁方与退款规则，恢复时禁止改绑。 */
  | "opening-configuration"
  | "replacement-configuration"
  /** ChannelProtocol 中需求的真实 message_id，用于恢复报价关联。 */
  | "hash-request-message-id"
  /** 从已验签 Kind 1 导出的静态报价摘要，供旧任务视图显示。 */
  | "quote-summary"
  /** 旧版本误加的采购上限；只保留历史读取兼容，不参与新采购或调度。 */
  | "pool-content-limit"
  /** 用户启动购买时固定的本文件完整 Block 价格上限（聪）。 */
  | "file-price-limit"
  | "latest-payment-transaction"
  /** 报价验签后固定的入库元信息；Worker 重启后不依赖已过期报价恢复提交。 */
  | "purchase-manifest"
  /** 同 Seed 多卖家下载计划的固定池预算与调度优先级。 */
  | "download-plan"
  | "close-transaction"
  | "refund-transaction"
  | "arbitrated-payment-transaction"
  | "opening-evidence"
  | "pool-evidence"
  | "delivery-evidence";

/** 多批交付按 PaymentAuthorizationID 建立独立 exact 证据，不会覆盖上一轮。 */
export type BitfsEvidenceName = BitfsFixedEvidenceName
  | `kind2-sign-digest-${string}`
  | `kind2-signature-${string}`
  | `kind5-sign-digest-${string}`
  | `kind5-signature-${string}`
  | `kind12-close-sign-digest-${string}`
  | `kind12-close-signature-${string}`
  | `kind1-request-quote-${string}`
  | `kind5-content-request-${string}`
  | `delivery-verified-at-${string}`
  | `kind6-content-delivery-${string}`
  | `kind7-payment-update-${string}`
  | `kind7-payment-sign-digest-${string}`
  | `kind7-payment-signature-${string}`
  | `latest-payment-transaction-${string}`
  /** 按付款授权 ID 保存已付款 Block 的传输速度样本。 */
  | `seller-speed-sample-${string}`
  | `kind10-retrieval-request-${string}` | `kind11-retrieval-response-${string}`;

export interface BitfsSessionRecord {
  /** 应用会话编号，不是 SDK 对象 ID。 */
  sessionId: string;
  /** 本会话的协议角色。 */
  role: "buyer" | "seller";
  /** 当前 Key 的压缩公钥。 */
  ownerPublicKeyHex: string;
  /** 对端压缩公钥。 */
  counterpartyPublicKeyHex: string;
  /** 本次买卖绑定的 Seed Hash。 */
  seedHashHex: string;
  /** 创建会话时的 Worker generation 记录；本次异步请求另由 Coordinator 当前 generation 拦截迟到结果。 */
  generation: number;
  /** 卖方运行实例标识；旧实例不得在重启后继续写入已接管会话。 */
  runtimeInstanceId?: string;
  /** 买方或卖方阶段。 */
  phase: BitfsBuyerPhase | BitfsSellerPhase;
  /** 已可靠写入的证据文件名。 */
  evidence: BitfsEvidenceName[];
  /** 当前需对账的 canonical txid。 */
  pendingTxid?: string;
  /** 当前唯一等待交付/付款处理的 PaymentAuthorizationID。 */
  pendingAuthorizationId?: string;
  /** 下一个时间截止点，UTC Unix 秒字符串。 */
  deadlineUnixSeconds?: string;
  /** 退款模板高度锁或时间锁数值。 */
  refundLockTime?: number;
  /** 记录修订号；每次 CAS 更新加一。 */
  revision: number;
  /** 首次创建时间；历史记录未知时不伪造。 */
  createdAt?: string;
  /** 最后更新时间，UTC ISO-8601。 */
  updatedAt: string;
  /** 稳定失败分类；不包含协议字节。 */
  failureCode?: string;
  /** 失败时可向用户展示的具体原因，保留在该次购买详情中。 */
  failureMessage?: string;
  /** 被新采购接替后仅允许旧资金恢复，不能继续请求内容。 */
  replacedBySessionId?: string;
  /**
   * 卖方报价命中时的宿主上下文（不透明的稳定仓身份），创建会话时写入。
   * 交付时回传给宿主内容解析器，重启恢复后保持报价与交付同源；买方会话不使用。
   */
  sellerContext?: string;
}

export interface BitfsSessionJournal {
  /** 仅当会话不存在时创建。 */
  create(record: Omit<BitfsSessionRecord, "revision" | "updatedAt" | "evidence"> & { evidence?: BitfsEvidenceName[] }, nowMs: number): Promise<BitfsSessionRecord>;
  /** 读取会话记录。 */
  get(sessionId: string): Promise<BitfsSessionRecord | undefined>;
  /** 按 revision + Provider ETag 原子推进阶段。 */
  update(sessionId: string, expectedRevision: number, patch: Partial<Pick<BitfsSessionRecord, "phase" | "pendingTxid" | "pendingAuthorizationId" | "deadlineUnixSeconds" | "refundLockTime" | "failureCode" | "failureMessage" | "replacedBySessionId" | "generation" | "runtimeInstanceId" | "sellerContext">>, nowMs: number): Promise<BitfsSessionRecord>;
  /** 先以 create-only 保存 exact bytes，回读一致后再把引用加入会话。 */
  putEvidence(sessionId: string, expectedRevision: number, name: BitfsEvidenceName, bytes: Uint8Array, nowMs: number): Promise<BitfsSessionRecord>;
  /** 读取 exact evidence 防御性副本。 */
  getEvidence(sessionId: string, name: BitfsEvidenceName): Promise<Uint8Array | undefined>;
  /** 分页扫描恢复记录。 */
  list(): Promise<BitfsSessionRecord[]>;
}

export function createBitfsSessionJournal(store: BitfsStore): BitfsSessionJournal {
  const recordPath = (id: string) => `sessions/${id}.json`;
  const evidencePath = (id: string, name: BitfsEvidenceName) => `evidence/${id}/${name}.bin`;
  const read = async (id: string): Promise<{ record: BitfsSessionRecord; revision?: string } | undefined> => {
    const object = await store.get(recordPath(id));
    if (!object) return undefined;
    let value: unknown;
    try { value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(object.bytes)); }
    catch { throw new Error("BitFS 会话索引损坏"); }
    return { record: parseRecord(value, id), ...(object.revision === undefined ? {} : { revision: object.revision }) };
  };
  const write = async (record: BitfsSessionRecord, options: { ifNoneMatch?: true; ifRevision?: string } = {}): Promise<void> => {
    const bytes = new TextEncoder().encode(`${JSON.stringify({ format: SESSION_FORMAT, version: SESSION_VERSION, ...record }, null, 2)}\n`);
    try {
      await store.put(recordPath(record.sessionId), bytes, options);
      traceBitfs("journal.session.committed", () => ({ record }));
    } catch (error) {
      traceBitfs("journal.session.failed", () => ({ sessionId: record.sessionId, phase: record.phase, revision: record.revision, error }));
      throw error;
    }
  };
  const mutate = async (id: string, expectedRevision: number, change: (current: BitfsSessionRecord) => BitfsSessionRecord): Promise<BitfsSessionRecord> => {
    const current = await read(id);
    if (!current || current.record.revision !== expectedRevision) throw new Error("BitFS 会话修订冲突");
    const next = change(current.record);
    await write(next, current.revision === undefined ? {} : { ifRevision: current.revision });
    const committed = await read(id);
    if (!committed || committed.record.revision !== next.revision) throw new Error("BitFS 会话状态提交失败");
    return committed.record;
  };
  return {
    async create(input, nowMs) {
      const record = { ...input, evidence: uniqueEvidence(input.evidence ?? []), revision: 1, createdAt: iso(nowMs), updatedAt: iso(nowMs) };
      await write(record, { ifNoneMatch: true });
      return (await read(record.sessionId))!.record;
    },
    async get(sessionId) { return (await read(sessionId))?.record; },
    async update(sessionId, expectedRevision, patch, nowMs) {
      return mutate(sessionId, expectedRevision, current => ({
        ...current,
        ...patch,
        revision: nextRevision(current.revision),
        updatedAt: iso(nowMs),
      }));
    },
    async putEvidence(sessionId, expectedRevision, name, bytes, nowMs) {
      if (bytes.byteLength === 0) throw new TypeError("BitFS 证据字节不能为空");
      const path = evidencePath(sessionId, name);
      const prior = await store.get(path);
      if (prior && !equal(prior.bytes, bytes)) throw new Error("BitFS 证据名已绑定不同 exact bytes");
      if (!prior) await store.put(path, bytes.slice(), { ifNoneMatch: true });
      const committed = await store.get(path);
      if (!committed || !equal(committed.bytes, bytes)) throw new Error("BitFS 证据持久化校验失败");
      traceBitfs("journal.evidence.committed", () => ({ sessionId, name, revision: expectedRevision, byteLength: bytes.byteLength, reused: Boolean(prior) }));
      return mutate(sessionId, expectedRevision, current => ({
        ...current,
        evidence: uniqueEvidence([...current.evidence, name]),
        revision: nextRevision(current.revision),
        updatedAt: iso(nowMs),
      }));
    },
    async getEvidence(sessionId, name) {
      const object = await store.get(evidencePath(sessionId, name));
      return object?.bytes.slice();
    },
    async list() {
      const records: BitfsSessionRecord[] = [];
      let cursor: string | undefined;
      do {
        const page = await store.list({ prefix: "sessions/", limit: 200, ...(cursor === undefined ? {} : { cursor }) });
        for (const file of page.files) {
          const match = /^sessions\/([0-9a-z][0-9a-z._-]{0,127})\.json$/u.exec(file.path);
          if (!match) continue;
          const item = await read(match[1]!);
          if (item) records.push(item.record);
        }
        cursor = page.nextCursor;
      } while (cursor !== undefined);
      return records.sort((left, right) => left.sessionId.localeCompare(right.sessionId));
    },
  };
}

function parseRecord(value: unknown, expectedId: string): BitfsSessionRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("BitFS 会话索引格式错误");
  const row = value as Record<string, unknown>;
  if (row.format !== SESSION_FORMAT || row.version !== SESSION_VERSION || row.sessionId !== expectedId) throw new Error("BitFS 会话索引版本错误");
  return parseRecoveredFields(row as unknown as BitfsSessionRecord);
}

/** Disk ingress only; internal updates use the typed record directly. */
function parseRecoveredFields(record: BitfsSessionRecord): BitfsSessionRecord {
  assertSessionId(record.sessionId);
  if (record.role !== "buyer" && record.role !== "seller") throw new Error("BitFS 会话角色错误");
  if (!PUBLIC_KEY_HEX.test(record.ownerPublicKeyHex) || !PUBLIC_KEY_HEX.test(record.counterpartyPublicKeyHex)) throw new Error("BitFS 会话公钥错误");
  if (!HASH_HEX.test(record.seedHashHex)) throw new Error("BitFS 会话 Seed Hash 错误");
  if (!Number.isSafeInteger(record.generation) || record.generation < 0) throw new Error("BitFS 会话 generation 错误");
  if (record.runtimeInstanceId !== undefined && !RUNTIME_INSTANCE_ID.test(record.runtimeInstanceId)) throw new Error("BitFS 会话运行实例标识错误");
  if (!allPhases.has(record.phase)) throw new Error("BitFS 会话阶段错误");
  if (!Number.isSafeInteger(record.revision) || record.revision < 1) throw new Error("BitFS 会话修订号错误");
  if (!Number.isFinite(Date.parse(record.updatedAt)) || new Date(Date.parse(record.updatedAt)).toISOString() !== record.updatedAt) throw new Error("BitFS 会话时间错误");
  if (record.createdAt !== undefined && (!Number.isFinite(Date.parse(record.createdAt)) || new Date(Date.parse(record.createdAt)).toISOString() !== record.createdAt)) throw new Error("BitFS 会话创建时间错误");
  if (record.pendingTxid !== undefined && !HASH_HEX.test(record.pendingTxid)) throw new Error("BitFS 会话 txid 错误");
  if (record.pendingAuthorizationId !== undefined && !HASH_HEX.test(record.pendingAuthorizationId)) throw new Error("BitFS 待处理付款授权编号错误");
  if (record.deadlineUnixSeconds !== undefined && !/^[1-9][0-9]*$/u.test(record.deadlineUnixSeconds)) throw new Error("BitFS 会话截止时间错误");
  if (record.refundLockTime !== undefined && (!Number.isSafeInteger(record.refundLockTime) || record.refundLockTime < 0 || record.refundLockTime > 0xffffffff)) throw new Error("BitFS 会话退款锁错误");
  if (record.replacedBySessionId !== undefined && !SESSION_ID.test(record.replacedBySessionId)) throw new Error("BitFS 替换任务编号无效");
  if (record.sellerContext !== undefined && (typeof record.sellerContext !== "string" || !/^[^\u0000-\u001f\u007f-\u009f]{1,128}$/u.test(record.sellerContext))) throw new Error("BitFS 会话卖方上下文错误");
  if (record.failureMessage !== undefined && (typeof record.failureMessage !== "string" || record.failureMessage.length > 2048)) throw new Error("BitFS 会话失败原因错误");
  if (record.failureCode !== undefined && !/^[a-z0-9._-]{1,64}$/u.test(record.failureCode)) throw new Error("BitFS 会话失败码错误");
  return {
    ...record,
    evidence: uniqueEvidence(record.evidence.map(assertEvidenceName)),
  };
}

const allPhases = new Set<BitfsBuyerPhase | BitfsSellerPhase>([
  "discovering", "quote-selected", "opening-presign", "funding-prepared", "funding-unknown", "funded",
  "request-prepared", "delivery-verified", "content-committing", "payment-unknown", "close-required", "completed",
  "close-requested", "close-unknown", "cancel-opening", "cancel-closing-pool", "cancel-close-unknown", "cancelled", "refund-ready", "refund-unknown", "refunded", "arbitration-retrieval", "quoted", "opening-presigned", "delivery-prepared", "payment-signing", "paid",
  "close-unknown", "closed", "arbitration-prepared", "arbitration-payment-unknown", "failed",
]);

const evidenceNames = new Set<BitfsFixedEvidenceName>([
  "arbitration-endpoint", "arbitration-sign-digest", "arbitration-signature",
  "kind1-quote", "kind2-opening-request", "kind3-opening-response", "kind4-funding-delivery",
  "kind5-content-request", "kind6-content-delivery", "kind7-payment-update", "kind8-arbitration-request",
  "kind9-arbitration-response", "kind10-retrieval-request", "kind11-retrieval-response", "kind12-close-request",
  "kind13-close-response", "funding-transaction",
  "kind12-close-sign-digest", "kind12-close-signature", "kind12-close-binding",
  "opening-configuration", "hash-request-message-id", "quote-summary", "pool-content-limit", "file-price-limit", "latest-payment-transaction", "close-transaction",
  "refund-transaction", "arbitrated-payment-transaction",
  "purchase-manifest",
  "download-plan",
  "opening-evidence", "pool-evidence", "delivery-evidence",
]);

function assertSessionId(value: string): string { if (!SESSION_ID.test(value)) throw new TypeError("BitFS 会话 ID 不合法"); return value; }
function assertEvidenceName(value: BitfsEvidenceName): BitfsEvidenceName {
  if (evidenceNames.has(value as BitfsFixedEvidenceName)
    || /^(kind2-sign-digest|kind2-signature|kind5-sign-digest|kind5-signature|kind1-request-quote|kind5-content-request|delivery-verified-at|kind6-content-delivery|kind7-payment-update|kind7-payment-sign-digest|kind7-payment-signature|kind12-close-sign-digest|kind12-close-signature|latest-payment-transaction|seller-speed-sample|kind10-retrieval-request|kind11-retrieval-response)-[0-9a-f]{64}$/u.test(value)) return value;
  throw new TypeError("BitFS 证据名不合法");
}
function uniqueEvidence(values: readonly BitfsEvidenceName[]): BitfsEvidenceName[] { return [...new Set(values)].sort(); }
function nextRevision(current: number): number {
  const next = current + 1;
  if (!Number.isSafeInteger(next)) throw new Error("BitFS 会话修订号耗尽");
  return next;
}
function iso(nowMs: number): string { return new Date(nowMs).toISOString(); }
function equal(left: Uint8Array, right: Uint8Array): boolean { return left.byteLength === right.byteLength && left.every((value, index) => value === right[index]); }
