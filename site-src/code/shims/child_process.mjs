// "git" on the pretend disk: it knows only which files are committed, and only when the page could tell.
import { disk, ROOT } from "./disk.mjs";
export function execFileSync(cmd, args) {
  const t = disk.tracked();
  if (cmd !== "git" || !t) throw new Error("not a git repository");
  if (args.includes("rev-parse")) return `${ROOT}\n`;
  if (args.includes("ls-files")) return `${t.join("\n")}\n`;
  throw new Error("not available");
}
