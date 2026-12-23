import { readFile } from "node:fs/promises";

import { setReader } from "@/data/store";

export const useDisk = () =>
  setReader(async (path) => {
    const file = await readFile(new URL(`../public/data/${path}`, import.meta.url));
    return file.buffer.slice(file.byteOffset, file.byteOffset + file.byteLength) as ArrayBuffer;
  });
