// Runs apart from the page, so the page stays usable while it reads.
import { openJob } from "./job.mjs";
import { run } from "./project.mjs";
self.onmessage = async ({ data }) => {
  try {
    const { files, github } = await openJob(data);
    self.postMessage({ id: data.id, report: JSON.parse(JSON.stringify(run(files, { github }))) });
  } catch (e) {
    self.postMessage({ id: data.id, error: e instanceof Error ? e.message : "Something went wrong while reading the files." });
  }
};
