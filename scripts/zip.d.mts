export interface ZipEntry {
  readonly path: string;
  readonly data: Buffer | Uint8Array;
}

export function createDeterministicZip(
  entries: readonly ZipEntry[],
  sourceDateEpoch: number,
): Buffer;

export function readZipEntries(zipBuf: Buffer): Map<string, Buffer>;
