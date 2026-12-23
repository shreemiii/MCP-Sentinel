"use client";

import { useEffect, useState } from "react";

export type Loaded<T> = { data?: T; error?: string };

/** Runs a loader and gives its result. `key` says when to load again; null means wait. */
export function useData<T>(key: string | number | null, load: () => Promise<T>): Loaded<T> {
  const [state, setState] = useState<{ key: string | number | null } & Loaded<T>>({ key: null });
  useEffect(() => {
    if (key === null) return;
    let live = true;
    load().then(
      (data) => live && setState({ key, data }),
      (error: unknown) => live && setState({ key, error: error instanceof Error ? error.message : "Could not load the data." }),
    );
    return () => {
      live = false;
    };
    // The key stands for the loader.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return state.key === key ? state : {};
}
