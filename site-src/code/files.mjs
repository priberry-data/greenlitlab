// Which of the dropped files count, and where the project starts.
// Installed packages and git's own store are never read, here or by the command.
export const wanted = (path) => !/(^|\/)(node_modules|\.git|__MACOSX)\//.test(path) && !/(^|\/)\.DS_Store$/.test(path);

// A ZIP or a dropped folder wraps the project in one folder. Windows' unzip adds a second with the same name. Any other
// folder stays, so the paths and ids match what the command says for that project.
export function unwrap(files) {
  const topOf = (list) => {
    const top = list[0]?.path.split("/")[0];
    return list.length && list.every((f) => f.path.startsWith(`${top}/`)) ? top : null;
  };
  const strip = (list, top) => list.map((f) => ({ ...f, path: f.path.slice(top.length + 1) }));
  const top = topOf(files);
  // Dropped on its own, a folder the checks go by keeps its name.
  if (!top || /^(supabase|src|app|pages|functions|firebase|\.claude|\.cursor|\.github)$/.test(top)) return files;
  const inner = strip(files, top);
  return topOf(inner) === top ? strip(inner, top) : inner;
}
