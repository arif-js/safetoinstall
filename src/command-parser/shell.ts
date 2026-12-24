export interface SimpleCommand {
  argv: string[];
  /** Operator that joins this command to the next one. */
  op?: "&&" | "||" | ";" | "|" | "&";
  /** Raw text had $(...), backticks or <(...) we cannot follow. */
  hasSubstitution: boolean;
  /** Text inside <(...) process substitution, if any. */
  procSubst: string[];
}

export interface ShellParse {
  commands: SimpleCommand[];
  error?: string;
}

/** A small POSIX style tokenizer: quotes, escapes, &&, ||, ;, |, & and new lines. */
export function parseShell(input: string): ShellParse {
  const commands: SimpleCommand[] = [];
  let argv: string[] = [];
  let word = "";
  let inWord = false;
  let hasSub = false;
  let procSubst: string[] = [];
  let i = 0;
  const pushWord = () => {
    if (inWord) argv.push(word);
    word = "";
    inWord = false;
  };
  const pushCommand = (op?: SimpleCommand["op"]) => {
    pushWord();
    if (argv.length || op === "|") commands.push({ argv, op, hasSubstitution: hasSub, procSubst });
    argv = [];
    hasSub = false;
    procSubst = [];
  };
  const readBalanced = (open: string, close: string): string => {
    let depth = 1;
    let out = "";
    while (i < input.length && depth > 0) {
      const ch = input[i]!;
      if (ch === "\\") {
        out += ch + (input[i + 1] ?? "");
        i += 2;
        continue;
      }
      if (ch === open) depth++;
      if (ch === close) depth--;
      if (depth > 0) out += ch;
      i++;
    }
    return out;
  };
  while (i < input.length) {
    const c = input[i]!;
    if (c === "\\") {
      if (input[i + 1] === "\n") {
        i += 2;
        continue;
      }
      word += input[i + 1] ?? "";
      inWord = true;
      i += 2;
      continue;
    }
    if (c === "'") {
      const end = input.indexOf("'", i + 1);
      if (end < 0) return { commands, error: "unclosed single quote" };
      word += input.slice(i + 1, end);
      inWord = true;
      i = end + 1;
      continue;
    }
    if (c === '"') {
      i++;
      let closed = false;
      while (i < input.length) {
        const d = input[i]!;
        if (d === "\\" && i + 1 < input.length && '"\\$`\n'.includes(input[i + 1]!)) {
          word += input[i + 1];
          i += 2;
          continue;
        }
        if (d === '"') {
          closed = true;
          i++;
          break;
        }
        if (d === "$" && input[i + 1] === "(") hasSub = true;
        if (d === "`") hasSub = true;
        word += d;
        i++;
      }
      if (!closed) return { commands, error: "unclosed double quote" };
      inWord = true;
      continue;
    }
    if (c === "$" && input[i + 1] === "(") {
      hasSub = true;
      i += 2;
      word += "$(" + readBalanced("(", ")") + ")";
      inWord = true;
      continue;
    }
    if (c === "`") {
      hasSub = true;
      const end = input.indexOf("`", i + 1);
      word += input.slice(i, end < 0 ? input.length : end + 1);
      i = end < 0 ? input.length : end + 1;
      inWord = true;
      continue;
    }
    if ((c === "<" || c === ">") && input[i + 1] === "(") {
      hasSub = true;
      i += 2;
      procSubst.push(readBalanced("(", ")"));
      inWord = false;
      continue;
    }
    if (c === "#" && !inWord) {
      const end = input.indexOf("\n", i);
      i = end < 0 ? input.length : end;
      continue;
    }
    if (c === "&" && input[i + 1] === "&") {
      pushCommand("&&");
      i += 2;
      continue;
    }
    if (c === "|" && input[i + 1] === "|") {
      pushCommand("||");
      i += 2;
      continue;
    }
    if (c === "|") {
      pushCommand("|");
      i += input[i + 1] === "&" ? 2 : 1;
      continue;
    }
    if (c === ";" || c === "\n" || c === "&" || c === "(" || c === ")" || c === "{" || c === "}") {
      if ((c === "{" || c === "}") && inWord) {
        word += c;
        i++;
        continue;
      }
      pushCommand(c === "&" ? "&" : ";");
      i++;
      continue;
    }
    if (c === " " || c === "\t" || c === "\r") {
      pushWord();
      i++;
      continue;
    }
    if (c === ">" || c === "<") {
      // redirection: drop a file descriptor number, skip the operator and its target word
      if (inWord && /^\d+$/.test(word)) {
        word = "";
        inWord = false;
      } else pushWord();
      i++;
      while (input[i] === ">" || input[i] === "<" || input[i] === "&") i++;
      while (input[i] === " ") i++;
      while (i < input.length && !" \t\n;&|".includes(input[i]!)) i++;
      continue;
    }
    word += c;
    inWord = true;
    i++;
  }
  pushCommand();
  return { commands };
}
