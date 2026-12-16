// 下载策略器内核适配器：组装/恢复任务、投递事件、收集命令并与 outbox 一起持久化。

import {
  createDownloadScheduler,
  nextWakeAt, restoreTask, step, view,
  type Command, type Config, type CreateTaskInput, type DownloadScheduler,
  type Event, type Payload, type Result, type State, type View,
} from "keymaster-trade-scheduler";
import { traceBitfs } from "../debug.js";
import { MonotonicClock, schedulerEventTimes } from "./clock.js";
import { schedulerKernelConfig, type SchedulerHostSettings } from "./settings.js";
import type { SchedulerOutboxEntry, SchedulerSnapshotStore } from "./store.js";

export interface SchedulerAdapterInit {
  store: SchedulerSnapshotStore;
  clock: MonotonicClock;
  seedHash: string;
  /** 已按本地字节重验的文件信息；缺省表示种子未知，内核先购买 Seed。 */
  fileInfo?: {
    blockHashes: string[];
    reusedBlockHashes?: string[];
  };
}

/** 同一 owner/network 生命周期内共享的调度器实例（配置相同则复用）。 */
const sharedSchedulers = new Map<string, { configJson: string; scheduler: DownloadScheduler }>();

/** 取回或创建该 owner/network 的共享实例；配置变化时重建，不影响已创建任务。 */
export function sharedDownloadScheduler(key: string, settings: SchedulerHostSettings): DownloadScheduler {
  const config: Config = schedulerKernelConfig(settings);
  const configJson = JSON.stringify(config);
  const cached = sharedSchedulers.get(key);
  if (cached && cached.configJson === configJson) return cached.scheduler;
  const scheduler = createDownloadScheduler(config);
  sharedSchedulers.set(key, { configJson, scheduler });
  return scheduler;
}

export interface SchedulerEventInput {
  /** 稳定事件编号：同一事实在重启和重放后必须复用同一编号。 */
  eventId: string;
  payload: Payload;
  /** 事实发生时刻；缺省与 receivedAt 相同。 */
  occurredAt?: number;
}

export class SchedulerAdapter {
  private mutationTail: Promise<void> = Promise.resolve();
  private retired = false;

  /** 撤销运行代际并等已进入的原子写完成；不删除任何责任或 outbox。 */
  retire(): Promise<void> {
    this.retired = true;
    return this.mutationTail;
  }

  /** 只串行化状态提交，不在锁内执行会回灌事件的协议命令。 */
  private mutate<T>(run: () => Promise<T>): Promise<T> {
    const result = this.mutationTail.then(run);
    this.mutationTail = result.then(() => undefined, () => undefined);
    return result;
  }

  private constructor(
    private readonly store: SchedulerSnapshotStore,
    private readonly clock: MonotonicClock,
    private state: State,
    private outbox: SchedulerOutboxEntry[],
  ) {}

  /** 恢复已有快照；没有则以设置建新任务并立即落盘。 */
  static async open(init: SchedulerAdapterInit & { scheduler: DownloadScheduler }): Promise<SchedulerAdapter> {
    traceBitfs("scheduler.open.start", () => ({ seedHash: init.seedHash }));
    const stored = await init.store.load().catch(error => {
      traceBitfs("scheduler.open.load.failed", () => ({ seedHash: init.seedHash, error }));
      throw error;
    });
    if (stored) {
      traceBitfs("scheduler.open.restore.start", () => ({
        seedHash: init.seedHash, revision: stored.snapshot.revision,
        stateRevision: stored.snapshot.state.revision,
        pools: Object.keys(stored.snapshot.state.pools).length,
        requests: Object.keys(stored.snapshot.state.requests).length,
        outbox: stored.snapshot.outbox.length,
      }));
      let state: State;
      try {
        state = restoreTask(stored.snapshot.state);
      } catch (error) {
        traceBitfs("scheduler.open.restore.failed", () => ({
          seedHash: init.seedHash, revision: stored.snapshot.revision,
          state: stored.snapshot.state, error,
        }));
        throw error;
      }
      traceBitfs("scheduler.open.restore.finish", () => ({
        seedHash: init.seedHash, revision: state.revision,
        pools: Object.keys(state.pools).length, requests: Object.keys(state.requests).length,
      }));
      return new SchedulerAdapter(init.store, init.clock, state, stored.snapshot.outbox.map((entry) => ({ ...entry })));
    }
    const create: CreateTaskInput = { seedHash: init.seedHash };
    if (init.fileInfo) {
      create.resume = {
        blockHashes: init.fileInfo.blockHashes,
        ...(init.fileInfo.reusedBlockHashes !== undefined ? { reusedBlockHashes: init.fileInfo.reusedBlockHashes } : {}),
      };
    }
    const state = init.scheduler.createTask(create);
    traceBitfs("scheduler.open.create", () => ({
      seedHash: init.seedHash, state, resume: create.resume !== undefined,
    }));
    const saved = await init.store.save({ state, outbox: [] }).catch(error => {
      traceBitfs("scheduler.open.save.failed", () => ({ seedHash: init.seedHash, error }));
      throw error;
    });
    traceBitfs("scheduler.open.finish", () => ({
      seedHash: init.seedHash, revision: saved.snapshot.state.revision, created: true,
    }));
    return new SchedulerAdapter(init.store, init.clock, saved.snapshot.state, []);
  }

  /**
   * 投递一个事实并推进内核；命令登记进 outbox 后与状态一起原子保存。
   * 返回本次新产生的命令，由执行层按 commandId 幂等执行。
   */
  handle(input: SchedulerEventInput, openingFee?: (command: Extract<Command, { type: "open" }>) => Promise<string | void>): Promise<Command[]> {
    return this.mutate(async () => {
      if (this.retired) return [];
      const receivedAt = this.clock.now();
      const times = schedulerEventTimes(input.occurredAt ?? receivedAt, receivedAt);
      const event = { ...input.payload, eventId: input.eventId, seedHash: this.state.seedHash, ...times } as Event;
      traceBitfs("scheduler.event.start", () => ({seedHash: this.state.seedHash, revision: this.state.revision, event,
        pools: this.state.pools, requests: this.state.requests}));
      let result: Result;
      try {
        result = step(this.state, event);
        // 纯内核先分配内容。仅对实际开池意图取得费率，再以同一事件生成持久状态。
        if (openingFee && result.commands.some(command => command.type === "open")) {
          const base = structuredClone(this.state);
          for (const command of result.commands) {
            if (command.type !== "open") continue;
            const fee = await openingFee(command);
            if (!fee) continue;
            const quote = event.type === "quote" && event.quote.id === command.quote.id
              ? event.quote : base.sellers[command.sellerId]?.quote;
            if (quote?.id === command.quote.id) quote.fees = { ...quote.fees, opening: fee, settlement: fee };
          }
          result = step(base, event);
        }
      } catch (error) {
        traceBitfs("scheduler.event.failed", () => ({
          seedHash: this.state.seedHash, eventId: event.eventId, event,
          state: this.state, error,
        }));
        throw error;
      }
      // 最后一批可能直接结束任务。交付完成事实与对应命令的确认必须同一次写入。
      const next = this.outbox.filter(({ command }) => command.type !== "download"
        || result.state.requests[command.requestId]?.state !== "settled");
      for (const command of result.commands) {
        if (!next.some((entry) => entry.commandId === command.commandId)) {
          next.push({ commandId: command.commandId, type: command.type, revision: command.revision, command });
        }
      }
      await this.store.save({ state: result.state, outbox: next }).catch(error => {
        traceBitfs("scheduler.event.save.failed", () => ({
          seedHash: this.state.seedHash, eventId: event.eventId,
          nextRevision: result.state.revision, error,
        }));
        throw error;
      });
      this.state = result.state;
      this.outbox = next;
      traceBitfs("scheduler.event.committed", () => ({seedHash: this.state.seedHash, eventId: event.eventId,
        revision: this.state.revision, failure: this.state.failure, commands: result.commands,
        pools: this.state.pools, requests: this.state.requests, spent: this.state.spent,
        pendingCommandIds: next.map(entry => entry.commandId)}));
      return result.commands;
    });
  }

  /** 命令对应的执行结果已经作为事实落盘后，从 outbox 移除。 */
  settle(commandId: string): Promise<void> {
    return this.mutate(async () => {
      if (this.retired) return;
      const next = this.outbox.filter((entry) => entry.commandId !== commandId);
      if (next.length === this.outbox.length) return;
      await this.store.save({ state: this.state, outbox: next });
      this.outbox = next;
      traceBitfs("scheduler.command.settled", () => ({seedHash: this.state.seedHash, commandId, pendingCommandIds: next.map(entry => entry.commandId)}));
    });
  }

  view(): View { return view(this.state); }

  /** 宿主按此重建定时器；重启后直接由恢复的 state 计算。 */
  nextWakeAt(): number | null { return nextWakeAt(this.state); }

  snapshot(): State { return this.state; }

  pendingCommands(): readonly SchedulerOutboxEntry[] { return this.outbox; }
}
