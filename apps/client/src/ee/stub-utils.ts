// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type { IPagination } from "@/lib/types.ts";

export const NOT_AVAILABLE = "Not available in this edition";

export const noop = (..._args: unknown[]): void => {};

export function emptyPage<T>(): IPagination<T> {
  return {
    items: [],
    meta: {
      limit: 0,
      hasNextPage: false,
      hasPrevPage: false,
      nextCursor: null,
      prevCursor: null,
    },
  };
}

export function notAvailable<T>(): Promise<T> {
  return Promise.reject(new Error(NOT_AVAILABLE));
}
