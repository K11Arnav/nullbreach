export interface DiffLine {
  type: "added" | "removed" | "context" | "header" | "file";
  content: string;
  lineNumberOld: number | null;
  lineNumberNew: number | null;
}

export interface DiffFile {
  oldPath: string;
  newPath: string;
  hunks: DiffHunk[];
}

export interface DiffHunk {
  header: string;
  lines: DiffLine[];
  oldStart: number;
  newStart: number;
}

export function parseDiff(raw: string): DiffFile[] {
  const files: DiffFile[] = [];
  const lines = raw.split("\n");

  let currentFile: DiffFile | null = null;
  let currentHunk: DiffHunk | null = null;
  let oldLine = 0;
  let newLine = 0;

  for (const line of lines) {
    if (line.startsWith("--- a/") || line.startsWith("--- /dev/null")) {
      const oldPath = line.replace("--- a/", "").replace("--- /dev/null", "/dev/null");
      currentFile = { oldPath, newPath: "", hunks: [] };
      currentHunk = null;
      continue;
    }
    if (line.startsWith("+++ b/") || line.startsWith("+++ /dev/null")) {
      if (currentFile) {
        currentFile.newPath = line.replace("+++ b/", "").replace("+++ /dev/null", "/dev/null");
        files.push(currentFile);
      }
      continue;
    }
    if (line.startsWith("@@")) {
      const match = line.match(/@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
      if (match && currentFile) {
        oldLine = parseInt(match[1]);
        newLine = parseInt(match[2]);
        currentHunk = { header: line, lines: [], oldStart: oldLine, newStart: newLine };
        currentFile.hunks.push(currentHunk);
      }
      continue;
    }
    if (!currentHunk) continue;

    if (line.startsWith("+") && !line.startsWith("+++")) {
      currentHunk.lines.push({ type: "added", content: line.slice(1), lineNumberOld: null, lineNumberNew: newLine++ });
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      currentHunk.lines.push({ type: "removed", content: line.slice(1), lineNumberOld: oldLine++, lineNumberNew: null });
    } else if (line.startsWith(" ")) {
      currentHunk.lines.push({ type: "context", content: line.slice(1), lineNumberOld: oldLine++, lineNumberNew: newLine++ });
    }
  }

  return files;
}
