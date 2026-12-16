import { buildArbitrationPaymentFromClaim, deriveOpeningDetails, type SellerPoolEvidence, type DeliveryRequestSummary } from "bitfs-protocol";

/** 在交付前实际构造仲裁候选，覆盖累计付款与规范矿工费。
 * 开池不以文件最低价格准入；本检查不签名、不广播，也不读取正文。 */
export async function assertBitfsDeliveryCapacity(pool: SellerPoolEvidence, summary: DeliveryRequestSummary): Promise<void> {
  if (summary.paymentSequence === undefined || summary.sellerAmountAfterSatoshis === undefined) throw new Error("BitFS 带授权请求缺少付款序号或累计金额");
  const details = await deriveOpeningDetails(pool.opening);
  buildArbitrationPaymentFromClaim(details.poolOutputSatoshis, details.poolLockingScript,
    pool.opening.refundTemplateRaw, summary.paymentSequence, summary.sellerAmountAfterSatoshis);
}
