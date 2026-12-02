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
