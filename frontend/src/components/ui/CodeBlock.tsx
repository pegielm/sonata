import { useState } from "react";
import { Icon } from "../icons";

function guessLanguage(name: string, code: string) {
  const lower = name.toLowerCase();
  if (lower.endsWith(".py")) return "Python";
  if (lower.endsWith(".ts") || lower.endsWith(".tsx")) return "TypeScript";
  if (lower.endsWith(".js") || lower.endsWith(".jsx")) return "JavaScript";
  if (lower.endsWith(".json") || code.trimStart().startsWith("{")) return "JSON";
  if (lower.endsWith(".sh") || lower.includes("shell") || lower.includes("bash")) return "Shell";
  if (lower.endsWith(".md")) return "Markdown";
  return "Code";
}

export function CodeBlock({
  code,
  filename = "",
  language,
  streaming = false,
}: {
  code: string;
  filename?: string;
  language?: string;
  streaming?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const lines = code.split("\n");
  const lang = language || guessLanguage(filename, code);
  async function copy() {
    await navigator.clipboard.writeText(code);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1400);
  }
  return (
    <div className={`bui-code ${streaming ? "streaming" : ""}`}>
      <div className="bui-code-head">
        <span>{filename || lang}</span>
        {filename && <span className="bui-code-language">{lang}</span>}
        <button onClick={copy} aria-label="Copy code">
          <Icon name={copied ? "check" : "copy"} size={12} /> {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre>
        <code>
          {lines.map((line, index) => (
            <span className="bui-code-line" key={index}>
              <span className="bui-code-number">{index + 1}</span>
              <span>{line || " "}</span>
            </span>
          ))}
          {streaming && <span className="bui-code-cursor" aria-hidden />}
        </code>
      </pre>
    </div>
  );
}
