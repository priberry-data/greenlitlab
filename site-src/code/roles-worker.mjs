// Apart from the first check's worker: its report never waits for this one, and nothing that goes wrong here touches it.
import { openJob } from "./job.mjs";
import { roles } from "./roles.mjs";
self.onmessage = async ({ data }) => {
  try {
    self.postMessage({ id: data.id, roles: await roles((await openJob(data)).files) });
  } catch {
    self.postMessage({ id: data.id, roles: { verdict: "NOT CHECKED", findings: [], notChecked: [], places: [], ignored: [], stopped: true } });
  }
};
