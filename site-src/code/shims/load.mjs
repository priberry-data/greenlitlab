// Rolelock's parser (Postgres' own, compiled for browsers), carried inside the built file: the page can't download it
// later, because it blocks every connection. Rolelock checks its hash before using it.
import bytes from "libpg-query/wasm/libpg-query.wasm";
export const loadParserWasm = () => ({ file: "libpg-query.wasm", bytes });
