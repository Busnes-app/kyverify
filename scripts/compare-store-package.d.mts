export interface StoreCompareResult {
  readonly ok: boolean;
  readonly diffs: readonly string[];
  readonly comparedFileCount: number;
}

export function compareStoreZipBuffers(
  storeBuf: Buffer,
  localBuf: Buffer,
): StoreCompareResult;
