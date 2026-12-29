// Runs apart from the page, so the page stays usable while it reads.
import { run } from "./project.mjs";
import { readZip } from "./zip.mjs";
import { wanted } from "./project.mjs";
const reader = new FileReaderSync();
self.onmessage = async ({ data }) => {
  try {
    let files, github = false;
    if (data.zip) ({ files, github } = await readZip(new Uint8Array(await data.zip.arrayBuffer()), wanted));
    else files = data.files.map(({ path, file }) => ({ path, size: file.size, read: () => new Uint8Array(reader.readAsArrayBuffer(file)) }));
    self.postMessage({ report: JSON.parse(JSON.stringify(run(files, { github }))), github });
  } catch (e) {
    self.postMessage({ error: e instanceof Error ? e.message : "Something went wrong while reading the files." });
  }
};
