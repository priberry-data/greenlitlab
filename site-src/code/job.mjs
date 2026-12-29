// What the page hands to a worker (a ZIP, or a folder's files) as a list the checks can read.
import { readZip } from "./zip.mjs";
import { wanted } from "./files.mjs";
const reader = new FileReaderSync();
export async function openJob(data) {
  if (data.zip) return readZip(new Uint8Array(await data.zip.arrayBuffer()), wanted);
  return { files: data.files.map(({ path, file }) => ({ path, size: file.size, read: () => new Uint8Array(reader.readAsArrayBuffer(file)) })), github: false };
}
