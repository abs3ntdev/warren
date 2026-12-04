// The same wire examples are validated against the Rust-derived schema in rewrites_api.rs.
// Keep this in the regular TypeScript check so scalar/list and view metadata drift fail CI.
import fixture from './rewrites.contract.json';
import type { RewritesDocument } from './rewrites';
import type { View } from './types';

export const rewriteContract = fixture.document satisfies RewritesDocument;
export const viewContract = fixture.views satisfies View[];
