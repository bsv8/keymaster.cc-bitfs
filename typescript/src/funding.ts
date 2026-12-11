// BitFS 买方资金账本与开池资金交易准备端口。
//
// 本文件只准备交易，不广播。调用方必须先把 exact bytes 写入 BitFS outbox；
// 只有 Worker 的交易广播器可以把已保存交易交给节点。

import { traceBitfs } from "./debug.js";
import type {
  BsvNetwork,
  ProtocolSpendPreview,
  ProtocolFundingPlan,
  ProtocolSpendService,
} from "./ports.js";
import type { BitfsStore } from "./ports.js";
import type { BitfsSessionJournal } from "./sessionJournal.js";
import type { BitfsTransactionJournal } from "./broadcast.js";

const ACCOUNT_FORMAT = "keymaster.bitfs-funding-account";
const ACCOUNT_VERSION = 1;
const OWNER_KEY_HEX = /^(02|03)[0-9a-f]{64}$/u;
const HASH_HEX = /^[0-9a-f]{64}$/u;
const SCRIPT_HEX = /^(?:[0-9a-f]{2})+$/u;

/** 资金输出的历史持久化状态；available 仅用于历史记录，不构成普通余额保护。 */
export type BitfsDedicatedUtxoState =
  | "split-pending"
  | "available"
  | "pool-occupied"
  | "recovery-pending"
  | "released";

/** 资金相关交易的用途。 */
export type BitfsFundingTransactionPurpose = "split" | "opening" | "close" | "refund" | "arbitration";

/** 资金相关交易等待恢复时的索引状态。 */
export type BitfsFundingTransactionState = "prepared" | "result-unknown" | "observed" | "failed";

/** 已通过交易解析器核验的本地资金输出。 */
export interface BitfsDedicatedUtxo {
  /** 交易哈希；与 vout 合起来唯一标识输出。 */
  txid: string;
  /** 交易输出序号。 */
  vout: number;
  /** 输出金额，使用十进制聪字符串避免 JSON 数字精度损失。 */
  valueSatoshis: string;
  /** 输出锁定脚本的小写十六进制。 */
  scriptHex: string;
  /** 历史输出状态。 */
  state: BitfsDedicatedUtxoState;
  /** 历史拆分或开池交易哈希。 */
  splitTxid?: string;
  /** 占用该输出的 BitFS 池编号。 */
  poolId?: string;
  /** 正在花费该输出的开池、关池或退款交易哈希。 */
  spendingTxid?: string;
}

/** 持久化的资金交易索引；交易原文单独保存在 BitFS transaction outbox。 */
export interface BitfsFundingTransaction {
  /** canonical 交易哈希。 */
  txid: string;
  /** 交易用途。 */
  purpose: BitfsFundingTransactionPurpose;
  /** 交易执行证据状态，不构成钱包输入冻结账本。 */
  state: BitfsFundingTransactionState;
  /** 原 P2PKH 业务提交编号；明确未派发／拒绝时封住原提交，不用于恢复 manager 冻结。 */
  p2pkhSubmissionId?: string;
  /** 本交易花费的输入 outpoint，格式为 `txid:vout`。 */
  inputOutpoints: string[];
  /** 交易创建的预期输出，观察原文后逐项核对。 */
  expectedOutputs: Array<Pick<BitfsDedicatedUtxo, "txid" | "vout" | "valueSatoshis" | "scriptHex">>;
  /** 关联的买卖池编号。 */
  poolId?: string;
  /** 开池交易的手续费上限，单位聪；恢复时重新校验。 */
  maxFeeSatoshis?: string;
  /** 开池交易的找零金额；没有找零时为 `0`。 */
  changeSatoshis?: string;
  /** 开池交易的找零脚本；有找零时必须回到当前 Key。 */
  changeScriptHex?: string;
}

/** 某一个买方资金池的可恢复资金记录。 */
export interface BitfsFundingPool {
  /** 买方应用内部的池编号。 */
  poolId: string;
  /** 创建资金池的开池交易哈希。 */
  fundingTxid: string;
  /** 开池交易创建的首个池输出。 */
  openingOutpoint: string;
  /** 开池交易的钱包输入证据，不作为占用集合。 */
  inputOutpoints: string[];
  /** 池当前状态。 */
  state: "funding-pending" | "funding-failed" | "open" | "recovery-pending" | "closed";
  /** 关池或退款交易哈希；提交后按该哈希对账。 */
  recoveryTxid?: string;
}

/** 一个 Seed 的资金账本；账本根位于独立的 `bitfs-journal` storage purpose。 */
export interface BitfsFundingAccount {
  /** 账本所属的当前 Key 压缩公钥。 */
  ownerPublicKeyHex: string;
  /** 本账本专属的 Seed Hash。 */
  seedHashHex: string;
  /** 资金所属公链网络。 */
  network: BsvNetwork;
  /** schema 版本；升级时不能误读旧资金记录。 */
  version: 1;
  /** 并发更新用的单调修订号。 */
  revision: number;
  /** 最后一次更新的 UTC ISO-8601 时间。 */
  updatedAt: string;
  /** 已登记的资金输出，包括交易核对所需的预期输出。 */
  utxos: BitfsDedicatedUtxo[];
  /** 该 Seed 的资金交易索引。 */
  transactions: BitfsFundingTransaction[];
  /** 已开池或待恢复的资金池。 */
  pools: BitfsFundingPool[];
}

/** 资金账本的持久化操作。 */
export interface BitfsFundingLedger {
  /** 读取或创建当前 Key + Seed + 网络对应的账本。 */
  getAccount(input: { ownerPublicKeyHex: string; seedHashHex: string; network: BsvNetwork; nowMs: number }): Promise<BitfsFundingAccount>;
  /** 登记历史拆分交易计划及输入、输出证据；随后必须把原文写入交易 outbox。 */
  prepareSplit(input: {
    ownerPublicKeyHex: string;
    seedHashHex: string;
    network: BsvNetwork;
    expectedRevision: number;
    txid: string;
    /** P2PKH 持久化预签提交编号。 */
    p2pkhSubmissionId: string;
    inputs: string[];
    outputs: Array<Pick<BitfsDedicatedUtxo, "txid" | "vout" | "valueSatoshis" | "scriptHex">>;
    nowMs: number;
  }): Promise<BitfsFundingAccount>;
  /** 核对历史拆分交易及输出证据，不决定钱包输入是否可分配。 */
  observeSplit(input: {
    ownerPublicKeyHex: string;
    seedHashHex: string;
    network: BsvNetwork;
    txid: string;
    actualOutputs: Array<Pick<BitfsDedicatedUtxo, "txid" | "vout" | "valueSatoshis" | "scriptHex">>;
    nowMs: number;
  }): Promise<BitfsFundingAccount>;
  /** 记录交易结果未知；调用者不得据此释放 manager 的原分配。 */
  markTransactionUnknown(input: {
    ownerPublicKeyHex: string;
    seedHashHex: string;
    network: BsvNetwork;
    txid: string;
    nowMs: number;
  }): Promise<BitfsFundingAccount>;
  /**
   * 记录已确定取消／拒绝的业务结果；不调用钱包释放，成功开池不能转为失败。
   */
  releaseDefinitelyUndispatchedTransaction(input: {
    ownerPublicKeyHex: string;
    seedHashHex: string;
    network: BsvNetwork;
    expectedRevision: number;
    txid: string;
    nowMs: number;
  }): Promise<BitfsFundingAccount>;
  /** 登记 manager 分配的输入证据与固定池输出，不建立钱包输入占用集合。 */
  reservePoolFunding(input: {
    ownerPublicKeyHex: string;
    seedHashHex: string;
    network: BsvNetwork;
    expectedRevision: number;
    poolId: string;
    txid: string;
    /** P2PKH 持久化预签提交编号。 */
    p2pkhSubmissionId: string;
    inputs: string[];
    /** manager 实际分配的输入，持久化仅为恢复手续费和交易证据。 */
    walletInputs?: Array<Pick<BitfsDedicatedUtxo, "txid" | "vout" | "valueSatoshis" | "scriptHex">>;
    openingOutput: Pick<BitfsDedicatedUtxo, "txid" | "vout" | "valueSatoshis" | "scriptHex">;
    /** 开池交易的当前 Key 普通找零输出；只记录证据，不隔离余额。 */
    changeOutput?: Pick<BitfsDedicatedUtxo, "txid" | "vout" | "valueSatoshis" | "scriptHex">;
    /** FundingTx 的最高手续费，恢复时重新核对。 */
    maxFeeSatoshis: string;
    /** FundingTx 的找零金额，恢复时重新核对。 */
    changeSatoshis: string;
    /** 当前 Key 的找零脚本。 */
    changeScriptHex: string;
    nowMs: number;
  }): Promise<BitfsFundingAccount>;
  /** 核对开池交易成功，钱包原输入已使用；保留真实协议池输出。 */
  observePoolFunding(input: {
    ownerPublicKeyHex: string;
    seedHashHex: string;
    network: BsvNetwork;
    poolId: string;
    actualInputs: string[];
    actualOutputs: Array<Pick<BitfsDedicatedUtxo, "txid" | "vout" | "valueSatoshis" | "scriptHex">>;
    nowMs: number;
  }): Promise<BitfsFundingAccount>;
  /** 持久化关池或退款交易及待回收输出；观察完成前继续保护资金。 */
  preparePoolRecovery(input: {
    ownerPublicKeyHex: string;
    seedHashHex: string;
    network: BsvNetwork;
    expectedRevision: number;
    poolId: string;
    purpose: "close" | "refund" | "arbitration";
    txid: string;
    /** 关池/退款交易实际花费的池状态 outpoint；必须从经 BitFSProtocol 验证的交易原文解析。 */
    spendingOutpoint: string;
    outputs: Array<Pick<BitfsDedicatedUtxo, "txid" | "vout" | "valueSatoshis" | "scriptHex">>;
    nowMs: number;
  }): Promise<BitfsFundingAccount>;
  /** 核对关池/退款交易；回到钱包的输出直接属于普通余额。 */
  observePoolRecovery(input: {
    ownerPublicKeyHex: string;
    seedHashHex: string;
    network: BsvNetwork;
    poolId: string;
    actualInputs: string[];
    actualOutputs: Array<Pick<BitfsDedicatedUtxo, "txid" | "vout" | "valueSatoshis" | "scriptHex">>;
    nowMs: number;
  }): Promise<BitfsFundingAccount>;
  /** 删除已结清采购的资金历史；未终态交易与其它池保持不变。 */
  forgetClosedPools(input: { ownerPublicKeyHex: string; seedHashHex: string; network: BsvNetwork; poolIds: string[]; nowMs: number }): Promise<void>;
}

/** Register the same verified recovery transaction despite unrelated business
 * evidence changing the account revision. Only this local CAS operation
 * retries: no signing, network dispatch or replacement transaction occurs.
 * Every attempt re-reads the account and retains the ledger's pool/plan guards.
 */
export async function prepareBitfsPoolRecoveryWithCurrentRevision(
  ledger: BitfsFundingLedger,
  input: Omit<Parameters<BitfsFundingLedger["preparePoolRecovery"]>[0], "expectedRevision">,
  assertActive: () => void,
): Promise<BitfsFundingAccount> {
  for (let attempt = 0; attempt < 4; attempt++) {
    assertActive();
    const account = await ledger.getAccount(input);
    assertActive();
    try { return await ledger.preparePoolRecovery({ ...input, expectedRevision: account.revision }); }
    catch (error) {
      if (!(error instanceof BitfsFundingError) || error.code !== "revision_conflict" || attempt === 3) throw error;
    }
  }
  throw new Error("BitFS recovery registration did not settle");
}

/** 创建使用条件写与 Worker 内串行队列的资金账本。 */
export function createBitfsFundingLedger(store: BitfsStore): BitfsFundingLedger {
  if (!store) throw new TypeError("BitFS 资金账本需要文件存储");
  const queuedMutations = new Map<string, Promise<void>>();
  const accountPath = (seedHashHex: string, network: BsvNetwork) => `funding/accounts/${assertNetwork(network)}/${assertHash(seedHashHex)}.json`;

  async function readAccount(path: string, owner: string, seed: string, network: BsvNetwork): Promise<{ account: BitfsFundingAccount; revision?: string } | undefined> {
    const object = await store.get(path);
    if (!object) return undefined;
    let value: unknown;
    try { value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(object.bytes)); }
    catch { throw new BitfsFundingError("integrity", "BitFS 资金账本格式损坏"); }
    return { account: parseAccount(value, owner, seed, network), ...(object.revision === undefined ? {} : { revision: object.revision }) };
  }

  async function serialize<T>(path: string, operation: () => Promise<T>): Promise<T> {
    const previous = queuedMutations.get(path) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const queued = previous.then(() => gate);
    queuedMutations.set(path, queued);
    await previous;
    try { return await operation(); }
    finally {
      release();
      if (queuedMutations.get(path) === queued) queuedMutations.delete(path);
    }
  }

  async function mutate(input: {
    ownerPublicKeyHex: string;
    seedHashHex: string;
    network: BsvNetwork;
    expectedRevision?: number;
    nowMs: number;
    change(current: BitfsFundingAccount): BitfsFundingAccount;
  }): Promise<BitfsFundingAccount> {
    const owner = assertOwner(input.ownerPublicKeyHex);
    const seed = assertHash(input.seedHashHex);
    const network = assertNetwork(input.network);
    const path = accountPath(seed, network);
    return serialize(path, async () => {
      const existing = await readAccount(path, owner, seed, network);
      const current = existing?.account ?? emptyAccount(owner, seed, network, input.nowMs);
      if (input.expectedRevision !== undefined && current.revision !== input.expectedRevision) {
        throw new BitfsFundingError("revision_conflict", "BitFS 资金账本已被另一个操作更新，请重新读取");
      }
      const candidate = input.change(current);
      const next = validateAccount({
        ...candidate,
        revision: current.revision + 1,
        updatedAt: iso(input.nowMs),
      }, owner, seed, network);
      const bytes = encodeAccount(next);
      const condition = existing
        ? (existing.revision === undefined ? {} : { ifRevision: existing.revision })
        : { ifNoneMatch: true as const };
      await store.put(path, bytes, condition);
      const committed = await readAccount(path, owner, seed, network);
      if (!committed || committed.account.revision !== next.revision || !equal(encodeAccount(committed.account), bytes)) {
        throw new BitfsFundingError("storage", "BitFS 资金账本写入后回读校验失败");
      }
      traceBitfs("funding.ledger.committed", () => ({ account: committed.account }));
      return committed.account;
    });
  }

  return {
    async forgetClosedPools(input) {
      await mutate({ ...input, change(current) {
        const ids = new Set(input.poolIds);
        for (const pool of current.pools) if (ids.has(pool.poolId) && pool.state !== "closed" && !(pool.state === "funding-failed" && current.transactions.filter(t => t.poolId === pool.poolId).every(t => t.state === "failed"))) throw new Error("未结清费用池不可删除");
        if (current.transactions.some(tx => tx.poolId && ids.has(tx.poolId) && tx.state !== "failed" && tx.state !== "observed")) throw new Error("存在未决资金交易的费用池不可删除");
        const removable = (tx: BitfsFundingAccount["transactions"][number]) => (tx.poolId ? ids.has(tx.poolId) : true)
          && (tx.state === "failed" || tx.state === "observed");
        const transactions = current.transactions.filter(tx => !removable(tx));
        const pools = current.pools.filter(pool => !ids.has(pool.poolId));
        const needed = new Set([...transactions.flatMap(tx => [...tx.inputOutpoints, ...tx.expectedOutputs.map(o => `${o.txid}:${o.vout}`)]), ...pools.map(p => p.openingOutpoint)]);
        return { ...current, pools, transactions, utxos: current.utxos.filter(u => needed.has(`${u.txid}:${u.vout}`)) };
      } });
    },
    async getAccount(input) {
      const owner = assertOwner(input.ownerPublicKeyHex);
      const seed = assertHash(input.seedHashHex);
      const network = assertNetwork(input.network);
      const path = accountPath(seed, network);
      const current = await readAccount(path, owner, seed, network);
      if (current) return current.account;
      return mutate({ ...input, ownerPublicKeyHex: owner, seedHashHex: seed, network, change: (value) => value });
    },

    prepareSplit(input) {
      const txid = assertHash(input.txid);
      const p2pkhSubmissionId = assertSubmissionId(input.p2pkhSubmissionId);
      const inputs = uniqueOutpoints(input.inputs);
      const outputs = validateExpectedOutputs(txid, input.outputs);
      if (outputs.length === 0) throw new BitfsFundingError("integrity", "专款拆分交易必须包含回到当前 Key 的输出");
      return mutate({ ...input, change(current) {
        const prior = current.transactions.find((item) => item.txid === txid);
        if (prior) {
          if (prior.purpose !== "split" || prior.p2pkhSubmissionId !== p2pkhSubmissionId
            || !sameStrings(prior.inputOutpoints, inputs) || !sameOutputs(prior.expectedOutputs, outputs)) {
            throw new BitfsFundingError("integrity", "同一拆分 txid 已绑定不同专款计划");
          }
          return current;
        }
        assertNewOutpoints(current, outputs);
        return {
          ...current,
          transactions: [...current.transactions, { txid, purpose: "split", state: "prepared", p2pkhSubmissionId, inputOutpoints: inputs, expectedOutputs: outputs }],
          utxos: [...current.utxos, ...outputs.map((output) => ({ ...output, state: "split-pending" as const, splitTxid: txid }))],
        };
      } });
    },

    observeSplit(input) {
      const txid = assertHash(input.txid);
      const actualOutputs = validateExpectedOutputs(txid, input.actualOutputs);
      return mutate({ ...input, change(current) {
        const transaction = requireTransaction(current, txid, "split");
        if (!sameOutputs(transaction.expectedOutputs, actualOutputs)) throw new BitfsFundingError("integrity", "拆分交易实际输出与持久化计划不一致");
        if (transaction.state === "observed") return current;
        return {
          ...current,
          transactions: replaceTransaction(current.transactions, { ...transaction, state: "observed" }),
          utxos: current.utxos.map((utxo) => utxo.splitTxid === txid && utxo.state === "split-pending" ? { ...utxo, state: "available" } : utxo),
        };
      } });
    },

    markTransactionUnknown(input) {
      const txid = assertHash(input.txid);
      return mutate({ ...input, change(current) {
        const index = current.transactions.findIndex((item) => item.txid === txid);
        if (index < 0) throw new BitfsFundingError("integrity", "待对账的 BitFS 专款交易不存在");
        const transaction = current.transactions[index]!;
        if (transaction.state === "observed") return current;
        return { ...current, transactions: replaceTransaction(current.transactions, { ...transaction, state: "result-unknown" }) };
      } });
    },

    releaseDefinitelyUndispatchedTransaction(input) {
      const txid = assertHash(input.txid);
      return mutate({ ...input, change(current) {
        const transaction = requireTransaction(current, txid);
        if (transaction.state === "observed") throw new BitfsFundingError("invalid_transition", "已观察到的 BitFS 交易不能按未派发释放");
        if (transaction.purpose === "opening" && current.pools.some(pool => pool.fundingTxid === txid
          && ["open", "recovery-pending", "closed"].includes(pool.state))) {
          throw new BitfsFundingError("invalid_transition", "已成功开池的资金只能关池或回收，不能释放原钱包分配");
        }
        if (transaction.state === "failed") return current;
        const expectedOutputKeys = new Set(transaction.expectedOutputs.map(outpointKey));
        const nextUtxos = current.utxos.map((utxo) => {
          const key = outpointKey(utxo);
          if (transaction.purpose === "split" && utxo.splitTxid === txid && utxo.state === "split-pending") {
            return { ...utxo, state: "released" as const };
          }
          if (transaction.purpose === "opening" && utxo.spendingTxid === txid) {
            return { ...utxo, state: "available" as const, poolId: undefined, spendingTxid: undefined };
          }
          if (expectedOutputKeys.has(key) && utxo.txid === txid) return { ...utxo, state: "released" as const, poolId: undefined, spendingTxid: undefined };
          if ((transaction.purpose === "close" || transaction.purpose === "refund") && utxo.spendingTxid === txid) {
            return { ...utxo, state: "pool-occupied" as const, spendingTxid: undefined };
          }
          return utxo;
        });
        const nextPools = transaction.poolId === undefined
          ? current.pools
          : current.pools.map((pool) => pool.poolId !== transaction.poolId
            ? pool
            : transaction.purpose === "opening"
              ? { ...pool, state: "funding-failed" as const }
              : { ...pool, state: "open" as const, recoveryTxid: undefined });
        return {
          ...current,
          transactions: replaceTransaction(current.transactions, { ...transaction, state: "failed" }),
          utxos: nextUtxos,
          pools: nextPools,
        };
      } });
    },

    reservePoolFunding(input) {
      const txid = assertHash(input.txid);
      const p2pkhSubmissionId = assertSubmissionId(input.p2pkhSubmissionId);
      const poolId = assertPoolId(input.poolId);
      const inputs = uniqueOutpoints(input.inputs);
      const openingOutput = validateExpectedOutputs(txid, [input.openingOutput])[0]!;
      if (openingOutput.vout !== 0) throw new BitfsFundingError("integrity", "BitFS 开池资金输出必须固定在第 0 个位置");
      const maxFeeSatoshis = assertSatoshiString(input.maxFeeSatoshis, false);
      const changeSatoshis = assertSatoshiString(input.changeSatoshis, true);
      const changeScriptHex = assertScript(input.changeScriptHex);
      const changeOutput = input.changeOutput === undefined
        ? undefined
        : validateExpectedOutputs(txid, [input.changeOutput])[0]!;
      if (changeSatoshis === "0") {
        if (changeOutput) throw new BitfsFundingError("integrity", "FundingTx 声明无找零却包含找零输出");
      } else if (!changeOutput
        || changeOutput.vout !== 1
        || changeOutput.valueSatoshis !== changeSatoshis
        || changeOutput.scriptHex !== changeScriptHex) {
        throw new BitfsFundingError("integrity", "FundingTx 找零输出与金额或当前 Key 脚本不一致");
      }
      const expectedOutputs = changeOutput ? [openingOutput, changeOutput] : [openingOutput];
      return mutate({ ...input, change(current) {
        const priorPool = current.pools.find((pool) => pool.poolId === poolId);
        if (priorPool && priorPool.state !== "funding-failed") {
          const priorTransaction = current.transactions.find((transaction) => transaction.txid === txid && transaction.purpose === "opening");
          if (priorPool.fundingTxid !== txid
            || !sameStrings(priorPool.inputOutpoints, inputs)
            || priorPool.openingOutpoint !== outpointKey(openingOutput)
            || !priorTransaction
            || !sameOutputs(priorTransaction.expectedOutputs, expectedOutputs)
            || priorTransaction.maxFeeSatoshis !== maxFeeSatoshis
            || priorTransaction.p2pkhSubmissionId !== p2pkhSubmissionId
            || priorTransaction.changeSatoshis !== changeSatoshis
            || priorTransaction.changeScriptHex !== changeScriptHex) {
            throw new BitfsFundingError("integrity", "同一 BitFS 池编号已绑定不同开池交易");
          }
          return current;
        }
        if (priorPool?.state === "funding-failed") {
          const priorTransaction = current.transactions.find((transaction) => transaction.txid === priorPool.fundingTxid && transaction.purpose === "opening");
          if (!priorTransaction || priorTransaction.state !== "failed") {
            throw new BitfsFundingError("integrity", "失败开池池编号未完成确定未派发释放，不能复用");
          }
        }
        const selected = inputs.map((key) => {
          const supplied = input.walletInputs?.find(item => outpointKey(item) === key);
          const historical = current.utxos.find(item => outpointKey(item) === key);
          const utxo = supplied ? validateUtxo({ ...supplied, state: "released" }) : historical;
          if (!utxo) throw new BitfsFundingError("input_unavailable", `开池输入 ${key} 缺少钱包证据`);
          return utxo;
        });
        if (current.utxos.some((item) => outpointKey(item) === outpointKey(openingOutput))) throw new BitfsFundingError("integrity", "开池输出已存在于资金账本");
        const transaction: BitfsFundingTransaction = {
          txid,
          purpose: "opening",
          state: "prepared",
          p2pkhSubmissionId,
          inputOutpoints: inputs,
          expectedOutputs,
          poolId,
          maxFeeSatoshis,
          changeSatoshis,
          changeScriptHex,
        };
        assertNewOutpoints(current, expectedOutputs);
        return {
          ...current,
          transactions: [...current.transactions, transaction],
          utxos: [
            ...current.utxos.filter(utxo => !inputs.includes(outpointKey(utxo))),
            ...selected.map(utxo => ({ ...utxo, state: "released" as const, poolId: undefined, spendingTxid: txid })),
            { ...openingOutput, state: "pool-occupied", poolId },
            ...(changeOutput ? [{ ...changeOutput, state: "released" as const }] : []),
          ],
          pools: priorPool ? replacePool(current.pools, {
            poolId,
            fundingTxid: txid,
            openingOutpoint: outpointKey(openingOutput),
            inputOutpoints: inputs,
            state: "funding-pending",
          }) : [...current.pools, {
            poolId,
            fundingTxid: txid,
            openingOutpoint: outpointKey(openingOutput),
            inputOutpoints: inputs,
            state: "funding-pending",
          }],
        };
      } });
    },

    observePoolFunding(input) {
      const poolId = assertPoolId(input.poolId);
      const actualInputs = uniqueOutpoints(input.actualInputs);
      return mutate({ ...input, change(current) {
        const pool = requirePool(current, poolId);
        const transaction = requireTransaction(current, pool.fundingTxid, "opening");
        const actualOutputs = validateExpectedOutputs(transaction.txid, input.actualOutputs);
        if (!sameStrings(transaction.inputOutpoints, actualInputs) || !sameOutputs(transaction.expectedOutputs, actualOutputs)) {
          throw new BitfsFundingError("integrity", "开池交易实际输入或输出与持久化计划不一致");
        }
        if (pool.state === "open") return current;
        if (pool.state !== "funding-pending") throw new BitfsFundingError("invalid_transition", "BitFS 池当前阶段不能确认开池");
        return {
          ...current,
          transactions: replaceTransaction(current.transactions, { ...transaction, state: "observed" }),
          utxos: current.utxos.map((utxo) => {
            if (pool.inputOutpoints.includes(outpointKey(utxo)) && utxo.spendingTxid === pool.fundingTxid) {
              return { ...utxo, state: "released", poolId: undefined, spendingTxid: undefined };
            }
            if (utxo.txid === transaction.txid && utxo.state === "split-pending" && utxo.splitTxid === transaction.txid) {
              return { ...utxo, state: "available" };
            }
            return utxo;
          }),
          pools: replacePool(current.pools, { ...pool, state: "open" }),
        };
      } });
    },

    preparePoolRecovery(input) {
      const poolId = assertPoolId(input.poolId);
      const txid = assertHash(input.txid);
      const spendingOutpoint = assertOutpoint(input.spendingOutpoint);
      const outputs = validateExpectedOutputs(txid, input.outputs);
      return mutate({ ...input, change(current) {
        const pool = requirePool(current, poolId);
        if (pool.state === "recovery-pending") {
          if (pool.recoveryTxid !== txid) throw new BitfsFundingError("integrity", "同一池的待恢复交易哈希发生变化");
          const transaction = requireTransaction(current, txid);
          if (transaction.purpose !== input.purpose
            || !sameStrings(transaction.inputOutpoints, [spendingOutpoint])
            || !sameOutputs(transaction.expectedOutputs, outputs)) {
            throw new BitfsFundingError("integrity", "同一待恢复交易的输入或找回输出发生变化");
          }
          return current;
        }
        if (pool.state !== "open") throw new BitfsFundingError("invalid_transition", "BitFS 池尚未开立或已经关闭");
        assertNewOutpoints(current, outputs);
        return {
          ...current,
          transactions: [...current.transactions, {
            txid,
            purpose: input.purpose,
            state: "prepared",
            inputOutpoints: [spendingOutpoint],
            expectedOutputs: outputs,
            poolId,
          }],
          utxos: current.utxos.map((utxo) => outpointKey(utxo) === pool.openingOutpoint
            ? { ...utxo, state: "recovery-pending" as const, spendingTxid: txid }
            : utxo).concat(outputs.map((output) => ({ ...output, state: "recovery-pending" as const, poolId, spendingTxid: txid }))),
          pools: replacePool(current.pools, { ...pool, state: "recovery-pending", recoveryTxid: txid }),
        };
      } });
    },

    observePoolRecovery(input) {
      const poolId = assertPoolId(input.poolId);
      const actualInputs = uniqueOutpoints(input.actualInputs);
      return mutate({ ...input, change(current) {
        const pool = requirePool(current, poolId);
        if (pool.state === "closed") return current;
        if (pool.state !== "recovery-pending" || !pool.recoveryTxid) throw new BitfsFundingError("invalid_transition", "BitFS 池没有待观察的关池或退款交易");
        const transaction = requireTransaction(current, pool.recoveryTxid);
        const actualOutputs = validateExpectedOutputs(transaction.txid, input.actualOutputs);
        if (!sameStrings(transaction.inputOutpoints, actualInputs) || !sameOutputs(transaction.expectedOutputs, actualOutputs)) {
          throw new BitfsFundingError("integrity", "回收交易实际输入或输出与持久化计划不一致");
        }
        return {
          ...current,
          transactions: replaceTransaction(current.transactions, { ...transaction, state: "observed" }),
          utxos: current.utxos.map((utxo) => {
            if (outpointKey(utxo) === pool.openingOutpoint) return { ...utxo, state: "released", spendingTxid: undefined };
            if (utxo.spendingTxid === pool.recoveryTxid && utxo.poolId === poolId) {
              return { ...utxo, state: "released", poolId: undefined, spendingTxid: undefined };
            }
            return utxo;
          }),
          pools: replacePool(current.pools, { ...pool, state: "closed" }),
        };
      } });
    },

  };
}

/**
 * 重启后核对本 Seed 的拆分计划与 exact outbox。
 *
 * ledger 有计划但 outbox 完全没有记录时，调用 P2PKH 封住原提交；若同运行期
 * 的原分配仍在，由 P2PKH 释放。其它不完整或未知状态只保留证据，不重建冻结。
 */
export async function recoverBitfsFundingSplits(input: {
  /** 当前 Vault Key 的压缩公钥。 */
  ownerPublicKeyHex: string;
  /** 本次采购文件的 Seed Hash。 */
  seedHashHex: string;
  /** 当前公链网络。 */
  network: BsvNetwork;
}, deps: Pick<BitfsFundingPrepareDeps, "ledger" | "transactions" | "parseTransaction" | "nowMs"> & {
  /** 交易无 outbox 时取消对应原提交，不依据 ledger 补建钱包冻结。 */
  releasePreparedSubmission(input: { ownerPublicKeyHex: string; network: BsvNetwork; txid: string; submissionId: string }): Promise<void>;
}): Promise<BitfsFundingAccount> {
  const owner = assertOwner(input.ownerPublicKeyHex);
  const seed = assertHash(input.seedHashHex);
  const network = assertNetwork(input.network);
  let account = await deps.ledger.getAccount({ ownerPublicKeyHex: owner, seedHashHex: seed, network, nowMs: deps.nowMs() });
  for (const planned of account.transactions.filter((item) => item.purpose === "split" && item.state !== "failed")) {
    const rawTransaction = await deps.transactions.getTransaction(planned.txid);
    const outboxRecord = await deps.transactions.getTransactionRecord(planned.txid);
    if (!rawTransaction) {
      if (outboxRecord || planned.state !== "prepared") throw new BitfsFundingError("integrity", `拆分交易 ${planned.txid} 缺少 outbox 原文，输入继续受保护`);
      const submissionId = planned.p2pkhSubmissionId;
      if (submissionId) {
        await deps.releasePreparedSubmission({ ownerPublicKeyHex: owner, network, txid: planned.txid, submissionId });
      } else {
        throw new BitfsFundingError("integrity", "未派发拆分交易缺少 P2PKH 提交编号，继续保护输入");
      }
      account = await deps.ledger.releaseDefinitelyUndispatchedTransaction({
        ownerPublicKeyHex: owner,
        seedHashHex: seed,
        network,
        expectedRevision: account.revision,
        txid: planned.txid,
        nowMs: deps.nowMs(),
      });
      continue;
    }
    const parsed = deps.parseTransaction(toHex(rawTransaction), planned.txid);
    const actualOutputs = parsed.outputs.map((output) => ({
      txid: parsed.canonicalTxid,
      vout: output.vout,
      valueSatoshis: String(output.valueSatoshis),
      scriptHex: assertScript(output.scriptHex),
    }));
    if (parsed.canonicalTxid !== planned.txid
      || !sameStrings(planned.inputOutpoints, parsed.inputs.map(normalizeOutpoint))
      || !sameOutputs(planned.expectedOutputs, actualOutputs)) {
      throw new BitfsFundingError("integrity", `拆分交易 ${planned.txid} 与 ledger 计划不一致，输入继续受保护`);
    }
    if (!outboxRecord) await deps.transactions.putTransaction(planned.txid, rawTransaction, deps.nowMs(), "wallet");
    if (outboxRecord?.state === "result-unknown" && planned.state === "prepared") {
      account = await deps.ledger.markTransactionUnknown({ ownerPublicKeyHex: owner, seedHashHex: seed, network, txid: planned.txid, nowMs: deps.nowMs() });
    } else if (outboxRecord?.state === "confirmed" && planned.state !== "observed") {
      account = await deps.ledger.observeSplit({ ownerPublicKeyHex: owner, seedHashHex: seed, network, txid: planned.txid, actualOutputs, nowMs: deps.nowMs() });
    }
  }
  return deps.ledger.getAccount({ ownerPublicKeyHex: owner, seedHashHex: seed, network, nowMs: deps.nowMs() });
}

/** 交易原文解析结果；Worker 使用 P2PKH 共识字节解析器实现此端口。 */
export interface BitfsFundingTransactionView {
  /** 从交易原文重新计算得到的 canonical txid。 */
  canonicalTxid: string;
  /** 原文中的全部输入 outpoint。 */
  inputs: string[];
  /** 原文中的输出序号、金额与锁定脚本。 */
  outputs: Array<{ vout: number; valueSatoshis: number; scriptHex: string }>;
}

/** 已经签名并持久化的开池交易；该结果不包含广播动作。 */
export interface PreparedBitfsFunding {
  /** BitFS 买卖会话编号。 */
  sessionId: string;
  /** 当前 Seed 资金池对应的交易哈希。 */
  txid: string;
  /** 需要交给 Worker 广播器的 exact 交易原文。 */
  rawTransaction: Uint8Array;
  /** 固定在第 0 个输出的开池 outpoint。 */
  openingOutpoint: { txid: string; vout: 0; valueSatoshis: string; scriptHex: string };
  /** manager 分配并由本交易引用的钱包输入。 */
  inputOutpoints: string[];
  /** 找零回当前 Key 的金额；无找零时为 0。 */
  changeSatoshis: string;
  /** 找零输出脚本；无找零时省略。 */
  changeScriptHex?: string;
  /** 原文输入金额减去输出金额得到的实际手续费。 */
  feeSatoshis: string;
}

/** Funding 准备器依赖的 Worker 端口。 */
export interface BitfsFundingPrepareDeps {
  /** 每次都必须提供已绑定当前 Key 的受限协议交易准备器。 */
  protocolSpend: ProtocolSpendService;
  /** 钱包输入由 manager 申请分配，不由 BitFS 根据账本选币或重复保护。 */
  planFunding(input: { ownerPublicKeyHex: string; network: BsvNetwork; amountSatoshis: number; feeRateSatoshisPerKb: number; outputs: Array<{ scriptHex: string; value: string }> }): Promise<ProtocolFundingPlan>;
  /** 广播前错误取消原申请后释放；广播未知／已成功均不释放，迟到签名作废。 */
  releaseFundingPlan(input: { ownerPublicKeyHex: string; network: BsvNetwork; allocationId: string; submissionId: string }): Promise<boolean>;
  /** 当前 Key 与网络对应的唯一找零地址和锁定脚本。 */
  resolveOwnerAddress(input: { ownerPublicKeyHex: string; network: BsvNetwork }): Promise<{ address: string; scriptHex: string }>;
  /** 共识交易解析器；必须从 raw transaction 计算 txid 与 outputs。 */
  parseTransaction(rawTransactionHex: string, expectedTxid?: string): BitfsFundingTransactionView;
  /** 原样保存 exact bytes 和 txid 的专用 BitFS outbox。 */
  transactions: BitfsTransactionJournal;
  /** 买卖状态与 exact 证据存储。 */
  sessions: BitfsSessionJournal;
  /** 当前 owner 的资金账本。 */
  ledger: BitfsFundingLedger;
  /** 每个持久化边界前核验当前 Key、网络和 Worker generation 仍匹配。 */
  assertCurrentContext(input: { ownerPublicKeyHex: string; network: BsvNetwork; generation: number }): void;
  /** 当前 UTC 毫秒，由 Worker 显式提供。 */
  nowMs(): number;
}

/**
 * 先通过 manager 申请钱包输入，再构造 FundingTx，不预先拆分专款。
 *
 * 此函数不会调用 protocolSpend.submit、广播器或节点；成功返回前，
 * exact raw、outbox 索引、池业务账本和会话证据均已先写入并回读校验。
 */
export async function prepareBitfsFunding(input: {
  /** 买卖会话编号。 */
  sessionId: string;
  /** 当前 Vault Key 的压缩公钥。 */
  ownerPublicKeyHex: string;
  /** 买卖对应的 Seed Hash。 */
  seedHashHex: string;
  /** 当前账户使用的公链网络。 */
  network: BsvNetwork;
  /** Worker 当前 generation；迟到请求必须被拒绝。 */
  generation: number;
  /** 从已验证报价和参与者公钥推导的池输出金额与锁定脚本。 */
  openingOutput: { valueSatoshis: string; scriptHex: string };
  /** 单个 P2PKH 签名输入的手续费率，单位聪/千字节。 */
  feeRateSatoshisPerKb: number;
  /** 允许的最高交易手续费，单位聪。 */
  maxFeeSatoshis: number;
}, deps: BitfsFundingPrepareDeps): Promise<PreparedBitfsFunding> {
  const owner = assertOwner(input.ownerPublicKeyHex);
  const seed = assertHash(input.seedHashHex);
  const network = assertNetwork(input.network);
  if (!Number.isSafeInteger(input.generation) || input.generation < 0) throw new BitfsFundingError("stale_session", "BitFS 会话世代无效");
  if (!Number.isSafeInteger(input.feeRateSatoshisPerKb) || input.feeRateSatoshisPerKb < 1) throw new BitfsFundingError("invalid_amount", "BitFS 交易手续费率不合法");
  if (!Number.isSafeInteger(input.maxFeeSatoshis) || input.maxFeeSatoshis < 1) throw new BitfsFundingError("invalid_amount", "BitFS 最高交易手续费不合法");
  const outputAmount = assertSatoshiString(input.openingOutput.valueSatoshis, false);
  const outputScript = assertScript(input.openingOutput.scriptHex);
  const outputAmountNumber = safeSatoshiNumber(outputAmount);
  deps.assertCurrentContext({ ownerPublicKeyHex: owner, network, generation: input.generation });

  const session = await deps.sessions.get(input.sessionId);
  if (!session || session.role !== "buyer" || session.ownerPublicKeyHex !== owner || session.seedHashHex !== seed) {
    throw new BitfsFundingError("stale_session", "BitFS 买方会话身份已变化");
  }
  const priorEvidence = await deps.sessions.getEvidence(input.sessionId, "funding-transaction");
  if (priorEvidence) {
    // Worker 可能在保存 exact bytes 后、更新阶段或资金账本前重启；
    // 从 evidence 原文重新求 txid，再补齐 outbox 与账本，绝不重新签名。
    const recoveredView = deps.parseTransaction(toHex(priorEvidence));
    const txid = assertHash(recoveredView.canonicalTxid);
    if (session.pendingTxid !== undefined && session.pendingTxid !== txid) throw new BitfsFundingError("integrity", "会话待对账 txid 与已保存 FundingTx 不一致");
    const stored = await deps.transactions.getTransaction(txid);
    if (stored && !equal(stored, priorEvidence)) throw new BitfsFundingError("integrity", "会话证据与交易 outbox 的 exact bytes 不一致");
    deps.assertCurrentContext({ ownerPublicKeyHex: owner, network, generation: input.generation });
    if (!stored) await deps.transactions.putTransaction(txid, priorEvidence, deps.nowMs(), "wallet");
    const expectedOutput = {
      txid,
      vout: 0,
      valueSatoshis: outputAmount,
      scriptHex: outputScript,
    } as const;
    const parsedOpening = recoveredView.outputs[0];
    if (!parsedOpening || parsedOpening.vout !== 0 || String(parsedOpening.valueSatoshis) !== expectedOutput.valueSatoshis || assertScript(parsedOpening.scriptHex) !== expectedOutput.scriptHex) {
      throw new BitfsFundingError("integrity", "恢复的 FundingTx 第 0 个输出与开池证据不一致");
    }
    let account = await deps.ledger.getAccount({ ownerPublicKeyHex: owner, seedHashHex: seed, network, nowMs: deps.nowMs() });
    const ownerAddress = await deps.resolveOwnerAddress({ ownerPublicKeyHex: owner, network });
    const ownerChangeScript = assertScript(ownerAddress.scriptHex);
    if (recoveredView.outputs.length < 1 || recoveredView.outputs.length > 2) throw new BitfsFundingError("integrity", "恢复的 FundingTx 输出数量无效");
    const recoveredChange = recoveredView.outputs[1];
    if (recoveredChange && assertScript(recoveredChange.scriptHex) !== ownerChangeScript) throw new BitfsFundingError("integrity", "恢复的 FundingTx 找零没有回到当前 Key");
    const inputOutpoints = uniqueOutpoints(recoveredView.inputs);
    const inputTotal = inputOutpoints.reduce((sum, key) => {
      const utxo = account.utxos.find((item) => outpointKey(item) === key);
      if (!utxo) throw new BitfsFundingError("integrity", `恢复的 FundingTx 输入 ${key} 不在资金账本中`);
      return sum + BigInt(utxo.valueSatoshis);
    }, 0n);
    const outputTotal = recoveredView.outputs.reduce((sum, item) => sum + BigInt(item.valueSatoshis), 0n);
    const recoveredFee = inputTotal - outputTotal;
    if (recoveredFee < 0n || recoveredFee > BigInt(input.maxFeeSatoshis)) throw new BitfsFundingError("integrity", "恢复的 FundingTx 手续费超过当前允许上限");
    if (!account.pools.some((pool) => pool.poolId === input.sessionId && pool.fundingTxid === txid)) {
      const priorPlan = account.transactions.find((transaction) => transaction.txid === txid && transaction.purpose === "opening");
      if (!priorPlan?.p2pkhSubmissionId) {
        throw new BitfsFundingError("integrity", "FundingTx 恢复账本缺少原 P2PKH 提交编号，不能补全业务证据");
      }
      deps.assertCurrentContext({ ownerPublicKeyHex: owner, network, generation: input.generation });
      await deps.ledger.reservePoolFunding({
        ownerPublicKeyHex: owner,
        seedHashHex: seed,
        network,
        expectedRevision: account.revision,
        poolId: input.sessionId,
        txid,
        p2pkhSubmissionId: priorPlan.p2pkhSubmissionId,
        inputs: inputOutpoints,
        openingOutput: expectedOutput,
        ...(recoveredChange ? {
          changeOutput: {
            txid,
            vout: recoveredChange.vout,
            valueSatoshis: String(recoveredChange.valueSatoshis),
            scriptHex: assertScript(recoveredChange.scriptHex),
          },
        } : {}),
        maxFeeSatoshis: String(input.maxFeeSatoshis),
        changeSatoshis: String(recoveredChange?.valueSatoshis ?? 0),
        changeScriptHex: ownerChangeScript,
        nowMs: deps.nowMs(),
      });
      account = await deps.ledger.getAccount({ ownerPublicKeyHex: owner, seedHashHex: seed, network, nowMs: deps.nowMs() });
    }
    const recoveredExpectedOutputs = recoveredView.outputs.map((output) => ({
      txid,
      vout: output.vout,
      valueSatoshis: String(output.valueSatoshis),
      scriptHex: assertScript(output.scriptHex),
    }));
    const recoveredPlan = account.transactions.find((transaction) => transaction.txid === txid && transaction.purpose === "opening");
    const recoveredPool = account.pools.find((pool) => pool.poolId === input.sessionId && pool.fundingTxid === txid);
    if (recoveredPlan?.state === "failed" || recoveredPool?.state === "funding-failed") {
      throw new BitfsFundingError("invalid_transition", "已取消或拒绝的 FundingTx 不可恢复派发，必须重新申请资金");
    }
    if (!recoveredPlan
      || !recoveredPlan.p2pkhSubmissionId
      || !recoveredPool
      || !sameStrings(recoveredPlan.inputOutpoints, inputOutpoints)
      || !sameOutputs(recoveredPlan.expectedOutputs, recoveredExpectedOutputs)
      || recoveredPlan.changeSatoshis !== String(recoveredChange?.valueSatoshis ?? 0)
      || recoveredPlan.changeScriptHex !== ownerChangeScript) {
      throw new BitfsFundingError("integrity", "FundingTx 恢复账本缺少完整开池或找零交易证据");
    }
    if (session.phase === "quote-selected") {
      deps.assertCurrentContext({ ownerPublicKeyHex: owner, network, generation: input.generation });
      await deps.sessions.update(input.sessionId, session.revision, { phase: "funding-prepared", pendingTxid: txid }, deps.nowMs());
    } else if (session.pendingTxid !== undefined && session.pendingTxid !== txid) {
      throw new BitfsFundingError("integrity", "买方会话待对账 txid 与 FundingTx 不一致");
    }
    return reconstructPreparedFunding(input.sessionId, txid, priorEvidence, recoveredView, account);
  }
  if (session.phase !== "quote-selected") throw new BitfsFundingError("invalid_transition", "只能在报价固定后、Kind 2 签署前准备 FundingTx");
  const change = await deps.resolveOwnerAddress({ ownerPublicKeyHex: owner, network });
  const changeScript = assertScript(change.scriptHex);
  const selection = await deps.planFunding({ ownerPublicKeyHex: owner, network, amountSatoshis: outputAmountNumber, feeRateSatoshisPerKb: input.feeRateSatoshisPerKb, outputs: [{ scriptHex: outputScript, value: outputAmount }] });
  let preview: ProtocolSpendPreview | undefined;
  try {
    deps.assertCurrentContext({ ownerPublicKeyHex: owner, network, generation: input.generation });
    const selectedInputs = selection.selected;
    const selected = selectedInputs.map(utxo => ({ txid: utxo.txid, vout: utxo.vout, valueSatoshis: String(utxo.value) }));
    preview = await deps.protocolSpend.presign({
      managerAllocationId: selection.allocationId,
      fundingSessionId: input.sessionId,
      inputs: selectedInputs,
      outputs: [{ value: outputAmountNumber, scriptHex: outputScript, label: "BitFS 开池资金" }],
      feeRateSatoshisPerKb: input.feeRateSatoshisPerKb,
      maxFeeSatoshis: input.maxFeeSatoshis,
      protocolKind: "fund",
      changeAddress: change.address,
    });
    deps.assertCurrentContext({ ownerPublicKeyHex: owner, network, generation: input.generation });
    const rawTransaction = fromHex(preview.rawTxHex);
    const parsed = deps.parseTransaction(preview.rawTxHex, preview.txid);
    const inputOutpoints = selected.map(outpointKey).sort();
    const actualInputOutpoints = parsed.inputs.map(normalizeOutpoint).sort();
    const actualFee = selected.reduce((sum, utxo) => sum + BigInt(utxo.valueSatoshis), 0n)
      - parsed.outputs.reduce((sum, item) => sum + BigInt(item.valueSatoshis), 0n);
    validatePreparedTransaction({
      preview,
      parsed,
      expectedTxid: preview.txid,
      owner,
      network,
      inputOutpoints,
      actualInputOutpoints,
      expectedInputs: selectedInputs,
      openingOutput: { valueSatoshis: outputAmount, scriptHex: outputScript },
      ownerChangeAddress: change.address,
      ownerChangeScriptHex: changeScript,
      actualFee,
      maxFeeSatoshis: BigInt(input.maxFeeSatoshis),
    });
    if (!preview.managerAllocationId) throw new BitfsFundingError("input_unavailable", "FundingTx 缺少运行期 manager 输入分配");
    if (!preview.submissionId) throw new BitfsFundingError("input_unavailable", "FundingTx 预签缺少 P2PKH 持久化提交编号");
    const opening = { txid: preview.txid, vout: 0, valueSatoshis: outputAmount, scriptHex: outputScript } as const;
    const poolId = input.sessionId;

    // 仅记录本次分配的交易证据，不再判断输入是否被其它账本记录占用。
    // 钱包找零始终为普通余额，实际可分配状态只由 manager 决定。
    const freshAccount = await deps.ledger.getAccount({ ownerPublicKeyHex: owner, seedHashHex: seed, network, nowMs: deps.nowMs() });
    await deps.ledger.reservePoolFunding({
      ownerPublicKeyHex: owner,
      seedHashHex: seed,
      network,
      expectedRevision: freshAccount.revision,
      poolId,
      txid: preview.txid,
      p2pkhSubmissionId: preview.submissionId,
      inputs: inputOutpoints,
      walletInputs: selected.map(utxo => ({ ...utxo, scriptHex: changeScript })),
      openingOutput: opening,
      ...(parsed.outputs[1] ? {
        changeOutput: {
          txid: preview.txid,
          vout: parsed.outputs[1].vout,
          valueSatoshis: String(parsed.outputs[1].valueSatoshis),
          scriptHex: assertScript(parsed.outputs[1].scriptHex),
        },
      } : {}),
      maxFeeSatoshis: String(input.maxFeeSatoshis),
      changeSatoshis: String(preview.changeSatoshis),
      changeScriptHex: changeScript,
      nowMs: deps.nowMs(),
    });

    // exact bytes 先锚定到会话；随后进入独立交易 outbox，不会重新签名。
    const latestSession = await deps.sessions.get(input.sessionId);
    if (!latestSession || latestSession.revision !== session.revision) throw new BitfsFundingError("revision_conflict", "BitFS 会话在准备交易期间已变化");
    deps.assertCurrentContext({ ownerPublicKeyHex: owner, network, generation: input.generation });
    const withEvidence = await deps.sessions.putEvidence(input.sessionId, latestSession.revision, "funding-transaction", rawTransaction, deps.nowMs());

    // exact 交易进入独立 outbox；putTransaction 会回读并比较全部交易字节。
    await deps.transactions.putTransaction(preview.txid, rawTransaction, deps.nowMs(), "wallet");
    const committed = await deps.sessions.update(input.sessionId, withEvidence.revision, { phase: "funding-prepared", pendingTxid: preview.txid }, deps.nowMs());
    if (committed.pendingTxid !== preview.txid || committed.phase !== "funding-prepared") throw new BitfsFundingError("storage", "FundingTx 会话状态回读校验失败");

    return {
      sessionId: input.sessionId,
      txid: preview.txid,
      rawTransaction: rawTransaction.slice(),
      openingOutpoint: opening,
      inputOutpoints,
      changeSatoshis: String(preview.changeSatoshis),
      ...(preview.changeSatoshis > 0 ? { changeScriptHex: changeScript } : {}),
      feeSatoshis: actualFee.toString(10),
    };
  } catch (error) {
    try {
      // Exact bytes on disk are business evidence, not a second input lock.
      // Cancel the original intention first; only broadcast-unknown/accepted
      // states refuse release. A late signer result cannot revive cancellation.
      const released = await deps.releaseFundingPlan({ownerPublicKeyHex: owner, network,
        allocationId: selection.allocationId, submissionId: selection.submissionId});
      if (released && preview) {
        const account = await deps.ledger.getAccount({ ownerPublicKeyHex: owner, seedHashHex: seed, network, nowMs: deps.nowMs() });
        if (account.transactions.some(transaction => transaction.txid === preview!.txid && transaction.purpose === "opening")) {
          await deps.ledger.releaseDefinitelyUndispatchedTransaction({ownerPublicKeyHex: owner, seedHashHex: seed, network,
            expectedRevision: account.revision, txid: preview.txid, nowMs: deps.nowMs()});
        }
      }
    } catch (cleanupError) { console.warn("BitFS funding plan cancellation failed", cleanupError); }
    throw error;
  }
}

/** Funding 准备期间产生的稳定错误；message 使用中文供本地诊断和界面映射。 */
export class BitfsFundingError extends Error {
  /** 可供 Coordinator 与界面映射的稳定错误分类。 */
  readonly code: BitfsFundingErrorCode;

  constructor(code: BitfsFundingErrorCode, message: string) {
    super(message);
    this.code = code;
    this.name = "BitfsFundingError";
  }
}

/** BitFS 资金准备的稳定错误分类。 */
export type BitfsFundingErrorCode =
  | "invalid_amount"
  | "invalid_identity"
  | "network_mismatch"
  | "insufficient_funds"
  | "input_unavailable"
  | "revision_conflict"
  | "integrity"
  | "storage"
  | "stale_session"
  | "invalid_transition";

function emptyAccount(owner: string, seed: string, network: BsvNetwork, nowMs: number): BitfsFundingAccount {
  return { ownerPublicKeyHex: owner, seedHashHex: seed, network, version: 1, revision: 0, updatedAt: iso(nowMs), utxos: [], transactions: [], pools: [] };
}

function parseAccount(value: unknown, owner: string, seed: string, network: BsvNetwork): BitfsFundingAccount {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new BitfsFundingError("integrity", "BitFS 资金账本不是对象");
  const row = value as Record<string, unknown>;
  if (row.format !== ACCOUNT_FORMAT || row.version !== ACCOUNT_VERSION) throw new BitfsFundingError("integrity", "BitFS 资金账本版本不支持");
  const account = validateAccount({
    ownerPublicKeyHex: row.ownerPublicKeyHex as string,
    seedHashHex: row.seedHashHex as string,
    network: row.network as BsvNetwork,
    version: row.version as 1,
    revision: row.revision as number,
    updatedAt: row.updatedAt as string,
    utxos: row.utxos as BitfsDedicatedUtxo[],
    transactions: row.transactions as BitfsFundingTransaction[],
    pools: row.pools as BitfsFundingPool[],
  }, owner, seed, network);
  return account;
}

function validateAccount(account: BitfsFundingAccount, owner: string, seed: string, network: BsvNetwork): BitfsFundingAccount {
  if (account.ownerPublicKeyHex !== owner || account.seedHashHex !== seed || account.network !== network) {
    throw new BitfsFundingError("network_mismatch", "BitFS 资金账本与当前 Key、Seed 或网络不一致");
  }
  if (account.version !== 1 || !Number.isSafeInteger(account.revision) || account.revision < 0) throw new BitfsFundingError("integrity", "BitFS 资金账本版本或修订号无效");
  if (!Array.isArray(account.utxos) || !Array.isArray(account.transactions) || !Array.isArray(account.pools)) throw new BitfsFundingError("integrity", "BitFS 资金账本列表字段损坏");
  const updatedAt = new Date(account.updatedAt);
  if (!Number.isFinite(updatedAt.getTime()) || updatedAt.toISOString() !== account.updatedAt) throw new BitfsFundingError("integrity", "BitFS 资金账本时间无效");
  const utxos = account.utxos.map(validateUtxo);
  const txs = account.transactions.map(validateFundingTransaction);
  const pools = account.pools.map(validatePool);
  if (new Set(utxos.map(outpointKey)).size !== utxos.length) throw new BitfsFundingError("integrity", "BitFS 资金账本包含重复 outpoint");
  if (new Set(txs.map((item) => item.txid)).size !== txs.length) throw new BitfsFundingError("integrity", "BitFS 资金账本包含重复交易哈希");
  if (new Set(pools.map((item) => item.poolId)).size !== pools.length) throw new BitfsFundingError("integrity", "BitFS 资金账本包含重复池编号");
  return { ...account, utxos, transactions: txs, pools };
}

function validateUtxo(value: BitfsDedicatedUtxo): BitfsDedicatedUtxo {
  const txid = assertHash(value.txid);
  if (!Number.isSafeInteger(value.vout) || value.vout < 0 || value.vout > 0xffffffff) throw new BitfsFundingError("integrity", "BitFS 专款输出序号无效");
  const state = value.state;
  if (!["split-pending", "available", "pool-occupied", "recovery-pending", "released"].includes(state)) throw new BitfsFundingError("integrity", "BitFS 专款输出状态无效");
  return {
    txid,
    vout: value.vout,
    valueSatoshis: assertSatoshiString(value.valueSatoshis, false),
    scriptHex: assertScript(value.scriptHex),
    state,
    ...(value.splitTxid === undefined ? {} : { splitTxid: assertHash(value.splitTxid) }),
    ...(value.poolId === undefined ? {} : { poolId: assertPoolId(value.poolId) }),
    ...(value.spendingTxid === undefined ? {} : { spendingTxid: assertHash(value.spendingTxid) }),
  };
}

function validateFundingTransaction(value: BitfsFundingTransaction): BitfsFundingTransaction {
  if (!["split", "opening", "close", "refund", "arbitration"].includes(value.purpose)) throw new BitfsFundingError("integrity", "BitFS 专款交易用途无效");
  if (!["prepared", "result-unknown", "observed", "failed"].includes(value.state)) throw new BitfsFundingError("integrity", "BitFS 专款交易状态无效");
  if (value.purpose === "opening" && (value.maxFeeSatoshis === undefined || value.changeSatoshis === undefined || value.changeScriptHex === undefined)) {
    throw new BitfsFundingError("integrity", "开池交易账本缺少手续费或找零校验字段");
  }
  return {
    txid: assertHash(value.txid),
    purpose: value.purpose,
    state: value.state,
    ...(value.p2pkhSubmissionId === undefined ? {} : { p2pkhSubmissionId: assertSubmissionId(value.p2pkhSubmissionId) }),
    inputOutpoints: uniqueOutpoints(value.inputOutpoints),
    expectedOutputs: validateExpectedOutputs(value.txid, value.expectedOutputs),
    ...(value.poolId === undefined ? {} : { poolId: assertPoolId(value.poolId) }),
    ...(value.maxFeeSatoshis === undefined ? {} : { maxFeeSatoshis: assertSatoshiString(value.maxFeeSatoshis, false) }),
    ...(value.changeSatoshis === undefined ? {} : { changeSatoshis: assertSatoshiString(value.changeSatoshis, true) }),
    ...(value.changeScriptHex === undefined ? {} : { changeScriptHex: assertScript(value.changeScriptHex) }),
  };
}

function validatePool(value: BitfsFundingPool): BitfsFundingPool {
  if (!["funding-pending", "funding-failed", "open", "recovery-pending", "closed"].includes(value.state)) throw new BitfsFundingError("integrity", "BitFS 池状态无效");
  return {
    poolId: assertPoolId(value.poolId),
    fundingTxid: assertHash(value.fundingTxid),
    openingOutpoint: assertOutpoint(value.openingOutpoint),
    inputOutpoints: uniqueOutpoints(value.inputOutpoints),
    state: value.state,
    ...(value.recoveryTxid === undefined ? {} : { recoveryTxid: assertHash(value.recoveryTxid) }),
  };
}

function encodeAccount(account: BitfsFundingAccount): Uint8Array {
  return new TextEncoder().encode(`${JSON.stringify({ format: ACCOUNT_FORMAT, ...account }, null, 2)}\n`);
}

function validatePreparedTransaction(input: {
  preview: ProtocolSpendPreview;
  parsed: BitfsFundingTransactionView;
  expectedTxid: string;
  owner: string;
  network: BsvNetwork;
  inputOutpoints: string[];
  actualInputOutpoints: string[];
  expectedInputs: Array<{ txid: string; vout: number; value: number; address: string }>;
  openingOutput: { valueSatoshis: string; scriptHex: string };
  ownerChangeAddress: string;
  ownerChangeScriptHex: string;
  actualFee: bigint;
  maxFeeSatoshis: bigint;
}): void {
  if (input.preview.ownerPublicKeyHex !== input.owner || input.preview.network !== input.network) throw new BitfsFundingError("network_mismatch", "FundingTx 的当前 Key 或网络与请求不一致");
  if (input.parsed.canonicalTxid !== input.expectedTxid || input.parsed.canonicalTxid !== input.preview.txid) throw new BitfsFundingError("integrity", "FundingTx 原文与 canonical txid 不一致");
  if (!sameStrings(input.inputOutpoints, input.actualInputOutpoints)) throw new BitfsFundingError("integrity", "FundingTx 原文包含账本以外的输入");
  const previewInputs = input.preview.inputs.map((item) => `${item.txid}:${item.vout}`).sort();
  const expectedPreviewInputs = input.expectedInputs.map((item) => `${item.txid}:${item.vout}`).sort();
  if (!sameStrings(previewInputs, expectedPreviewInputs)
    || input.preview.inputs.some((item, index) => {
      const expected = input.expectedInputs.find((candidate) => candidate.txid === item.txid && candidate.vout === item.vout);
      return !expected || expected.value !== item.value || expected.address !== item.address;
    })) throw new BitfsFundingError("integrity", "P2PKH 预览输入与钱包输入选择不一致");
  if (input.preview.outputs.length !== 1
    || input.preview.outputs[0]?.value !== Number(input.openingOutput.valueSatoshis)
    || assertScript(input.preview.outputs[0]?.scriptHex ?? "") !== input.openingOutput.scriptHex
    || input.preview.changeAddress !== input.ownerChangeAddress) {
    throw new BitfsFundingError("integrity", "P2PKH 预览输出或找零地址与开池计划不一致");
  }
  if (input.parsed.outputs.length < 1 || input.parsed.outputs.length > 2) throw new BitfsFundingError("integrity", "FundingTx 只能包含固定开池输出与找零输出");
  const opening = input.parsed.outputs[0]!;
  if (opening.vout !== 0 || String(opening.valueSatoshis) !== input.openingOutput.valueSatoshis || assertScript(opening.scriptHex) !== input.openingOutput.scriptHex) {
    throw new BitfsFundingError("integrity", "FundingTx 的第 0 个输出与开池证据不一致");
  }
  const parsedChange = input.parsed.outputs[1];
  if (input.preview.changeSatoshis > 0) {
    if (!parsedChange || parsedChange.vout !== 1 || parsedChange.valueSatoshis !== input.preview.changeSatoshis || assertScript(parsedChange.scriptHex) !== input.ownerChangeScriptHex) {
      throw new BitfsFundingError("integrity", "FundingTx 找零没有完整返回当前 Key");
    }
  } else if (parsedChange) {
    throw new BitfsFundingError("integrity", "FundingTx 出现未声明的额外输出");
  }
  if (input.actualFee < 0n || input.actualFee !== BigInt(input.preview.estimatedFeeSatoshis) || input.actualFee > input.maxFeeSatoshis) {
    throw new BitfsFundingError("invalid_amount", "FundingTx 手续费超出上限或与 P2PKH 交易预览不一致");
  }
}

function reconstructPreparedFunding(
  sessionId: string,
  txid: string,
  rawTransaction: Uint8Array,
  view: BitfsFundingTransactionView,
  account: BitfsFundingAccount,
): PreparedBitfsFunding {
  const pool = account.pools.find((item) => item.poolId === sessionId && item.fundingTxid === txid);
  const opening = pool && account.utxos.find((item) => outpointKey(item) === pool.openingOutpoint);
  const transaction = account.transactions.find((item) => item.txid === txid && item.purpose === "opening");
  if (!pool || !opening || !transaction || view.canonicalTxid !== txid) throw new BitfsFundingError("integrity", "FundingTx 恢复索引不完整");
  const changeOutput = view.outputs[1];
  return {
    sessionId,
    txid,
    rawTransaction: rawTransaction.slice(),
    openingOutpoint: { txid: opening.txid, vout: 0, valueSatoshis: opening.valueSatoshis, scriptHex: opening.scriptHex },
    inputOutpoints: [...transaction.inputOutpoints],
    changeSatoshis: changeOutput ? String(changeOutput.valueSatoshis) : "0",
    ...(changeOutput ? { changeScriptHex: changeOutput.scriptHex } : {}),
    feeSatoshis: openingFee(account, transaction, view.outputs),
  };
}

/** 已观察开池交易的输入与输出已由专款账本逐项核对。 */
export function observedBitfsOpeningFee(account: BitfsFundingAccount, poolId: string): string {
  const pool = requirePool(account, poolId);
  const transaction = requireTransaction(account, pool.fundingTxid, "opening");
  if (transaction.state !== "observed") throw new BitfsFundingError("integrity", "开池交易尚未观察，无法确认实际矿工费");
  return openingFee(account, transaction, transaction.expectedOutputs);
}

function openingFee(
  account: BitfsFundingAccount,
  transaction: BitfsFundingTransaction,
  outputs: readonly { valueSatoshis: string | number }[],
): string {
  const inputTotal = transaction.inputOutpoints.reduce((sum, key) => {
    const utxo = account.utxos.find((item) => outpointKey(item) === key);
    if (!utxo) throw new BitfsFundingError("integrity", `FundingTx 输入 ${key} 不在资金账本中`);
    return sum + BigInt(utxo.valueSatoshis);
  }, 0n);
  const fee = inputTotal - outputs.reduce((sum, item) => sum + BigInt(item.valueSatoshis), 0n);
  if (fee < 0n) throw new BitfsFundingError("integrity", "FundingTx 输入金额小于输出金额");
  return fee.toString(10);
}

function requireTransaction(account: BitfsFundingAccount, txid: string, purpose?: BitfsFundingTransactionPurpose): BitfsFundingTransaction {
  const transaction = account.transactions.find((item) => item.txid === txid && (purpose === undefined || item.purpose === purpose));
  if (!transaction) throw new BitfsFundingError("integrity", `BitFS 专款交易 ${txid} 不存在`);
  return transaction;
}

function requirePool(account: BitfsFundingAccount, poolId: string): BitfsFundingPool {
  const pool = account.pools.find((item) => item.poolId === poolId);
  if (!pool) throw new BitfsFundingError("integrity", `BitFS 资金池 ${poolId} 不存在`);
  return pool;
}

function replaceTransaction(items: BitfsFundingTransaction[], next: BitfsFundingTransaction): BitfsFundingTransaction[] {
  return items.map((item) => item.txid === next.txid ? next : item);
}

function replacePool(items: BitfsFundingPool[], next: BitfsFundingPool): BitfsFundingPool[] {
  return items.map((item) => item.poolId === next.poolId ? next : item);
}

function assertNewOutpoints(account: BitfsFundingAccount, outputs: Array<Pick<BitfsDedicatedUtxo, "txid" | "vout">>): void {
  const existing = new Set(account.utxos.map(outpointKey));
  for (const output of outputs) {
    if (existing.has(outpointKey(output))) throw new BitfsFundingError("integrity", `专款 outpoint ${outpointKey(output)} 已存在`);
  }
}

function validateExpectedOutputs(txid: string, outputs: Array<Pick<BitfsDedicatedUtxo, "txid" | "vout" | "valueSatoshis" | "scriptHex">>): BitfsFundingTransaction["expectedOutputs"] {
  if (!Array.isArray(outputs)) throw new BitfsFundingError("integrity", "BitFS 专款交易输出列表无效");
  const result = outputs.map((output) => {
    const normalized = validateUtxo({ ...output, state: "available" });
    if (normalized.txid !== txid) throw new BitfsFundingError("integrity", "专款预期输出 txid 与当前交易不一致");
    return { txid: normalized.txid, vout: normalized.vout, valueSatoshis: normalized.valueSatoshis, scriptHex: normalized.scriptHex };
  }).sort((left, right) => left.vout - right.vout);
  if (new Set(result.map((item) => item.vout)).size !== result.length) throw new BitfsFundingError("integrity", "BitFS 专款交易包含重复输出序号");
  return result;
}

function sameOutputs(left: BitfsFundingTransaction["expectedOutputs"], right: BitfsFundingTransaction["expectedOutputs"]): boolean {
  const a = [...left].sort((x, y) => x.vout - y.vout);
  const b = [...right].sort((x, y) => x.vout - y.vout);
  return a.length === b.length && a.every((item, index) => item.txid === b[index]!.txid && item.vout === b[index]!.vout
    && item.valueSatoshis === b[index]!.valueSatoshis && item.scriptHex === b[index]!.scriptHex);
}

function uniqueOutpoints(values: string[]): string[] {
  if (!Array.isArray(values) || values.length === 0) throw new BitfsFundingError("integrity", "BitFS 资金交易必须绑定至少一个输入 outpoint");
  const result = values.map(assertOutpoint);
  if (new Set(result).size !== result.length) throw new BitfsFundingError("integrity", "BitFS 资金交易包含重复输入 outpoint");
  return result.sort();
}

function sameStrings(left: string[], right: string[]): boolean {
  const a = [...left].sort();
  const b = [...right].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function outpointKey(value: Pick<BitfsDedicatedUtxo, "txid" | "vout">): string { return `${value.txid}:${value.vout}`; }

function normalizeOutpoint(value: string): string { return assertOutpoint(value); }

function assertOutpoint(value: string): string {
  if (typeof value !== "string") throw new BitfsFundingError("integrity", "BitFS outpoint 格式无效");
  const match = /^([0-9a-f]{64}):(0|[1-9][0-9]*)$/u.exec(value);
  if (!match || Number(match[2]) > 0xffffffff) throw new BitfsFundingError("integrity", "BitFS outpoint 格式无效");
  return `${match[1]}:${Number(match[2])}`;
}

function assertOwner(value: string): string {
  if (typeof value !== "string" || !OWNER_KEY_HEX.test(value)) throw new BitfsFundingError("invalid_identity", "BitFS 资金账本需要 33 字节压缩公钥");
  return value;
}

function assertHash(value: string): string {
  if (typeof value !== "string" || !HASH_HEX.test(value)) throw new BitfsFundingError("integrity", "BitFS 资金记录中的 Hash 格式无效");
  return value;
}

function assertPoolId(value: string): string {
  if (typeof value !== "string" || !/^[0-9a-z][0-9a-z._-]{0,127}$/u.test(value)) throw new BitfsFundingError("integrity", "BitFS 资金池编号格式无效");
  return value;
}

function assertSubmissionId(value: string): string {
  if (typeof value !== "string" || !/^[0-9A-Za-z._-]{1,128}$/u.test(value)) throw new BitfsFundingError("integrity", "P2PKH 持久化提交编号无效");
  return value;
}

function assertNetwork(value: unknown): BsvNetwork {
  if (value !== "main" && value !== "test") throw new BitfsFundingError("network_mismatch", "BitFS 资金网络无效");
  return value;
}

function assertScript(value: string): string {
  if (typeof value !== "string" || !SCRIPT_HEX.test(value) || value !== value.toLowerCase()) throw new BitfsFundingError("integrity", "BitFS 交易脚本必须是非空小写十六进制");
  return value;
}

function assertSatoshiString(value: string, allowZero: boolean): string {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/u.test(value) || (!allowZero && value === "0")) throw new BitfsFundingError("invalid_amount", "聪金额必须是规范的十进制整数字符串");
  return value;
}

function safeSatoshiNumber(value: string): number {
  const amount = BigInt(value);
  if (amount > BigInt(Number.MAX_SAFE_INTEGER)) throw new BitfsFundingError("invalid_amount", "当前 P2PKH 交易端口无法安全表示该聪金额");
  return Number(amount);
}

function iso(nowMs: number): string {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) throw new BitfsFundingError("integrity", "BitFS 资金时间必须是非负毫秒整数");
  return new Date(nowMs).toISOString();
}

function fromHex(value: string): Uint8Array {
  if (typeof value !== "string" || value.length === 0 || value.length % 2 !== 0 || !/^[0-9a-f]+$/iu.test(value)) throw new BitfsFundingError("integrity", "FundingTx 原文不是有效十六进制");
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index += 1) bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  return bytes;
}

function toHex(value: Uint8Array): string { return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join(""); }

function equal(left: Uint8Array, right: Uint8Array): boolean { return left.byteLength === right.byteLength && left.every((byte, index) => byte === right[index]); }
