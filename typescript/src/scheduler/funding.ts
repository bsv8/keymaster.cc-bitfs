import type { Command } from "keymaster-trade-scheduler";

/** 开池使用调度命令确定的金额。 */
export function schedulerOpeningBudget(command: Extract<Command, { type: "open" }>) {
  return {
    amount: BigInt(command.amount),
  };
}

/** 专款账本的 expectedOutputs 仅包含买方回款。
 * committed 已在交付时计入内容支出，closed.spent 只能再计剩余费用。
 * 真实开池金额不符或负费用均留作 unknown，不能伪造结清。 */
export function schedulerCloseAmounts(input: {
  amount: bigint; openingAmount: bigint; returned: bigint; committed: bigint;
}): { returned: string; spent: string } | undefined {
  const spent = input.openingAmount - input.returned - input.committed;
  if (input.amount !== input.openingAmount || input.returned < 0n || spent < 0n) return undefined;
  return { returned: input.returned.toString(10), spent: spent.toString(10) };
}
