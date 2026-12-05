export interface BrandBuild {
  readonly suite: string;
  readonly products: Readonly<
    Record<string, { readonly title: string; readonly manifest: { readonly short_name: string } }>
  >;
}

export function fillBrand(
  text: string,
  brand?: BrandBuild,
  escape?: (value: string) => string,
): string;

/** Reads wasm/out, refusing any file that differs from wasm/SHA256SUMS or is not listed. */
export function readPinnedWasm(dir?: string): Map<string, Buffer>;
