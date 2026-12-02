/**
 * Display names from ky-ui's generated brand-build.json (vendor/ky-ui, refreshed by
 * scripts/sync-ky-ui.mjs). Never hard-code a product or suite name; IDs stay as they are.
 */

import brand from "../../vendor/ky-ui/brand-build.json";

export type BrandProductId = keyof typeof brand.products;

/** The suite wordmark, e.g. "Zentri.me". */
export const SUITE_NAME: string = brand.suite;

/** This extension's display name, e.g. "Zentri.me Verify". */
export const PRODUCT_NAME: string = brand.products.kyverify.title;

export function productTitle(id: BrandProductId): string {
  return brand.products[id].title;
}
