import { useState } from "react";
import { Icon } from "./icons";

function scalar(value: unknown) {
  if (value === null) return "null";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

export function StructuredToolOutput({
  value,
  contentType,
  serverName,
}: {
  value: unknown;
  contentType?: string;
  serverName?: string;
}) {
  const [copied, setCopied] = useState(false);
  if (value === undefined || value === null) return null;
  const json = JSON.stringify(value, null, 2);
  const rows: Array<[string, unknown]> = Array.isArray(value)
    ? value.map((item, index) => [String(index + 1), item])
    : typeof value === "object"
      ? Object.entries(value as Record<string, unknown>)
      : [["value", value]];

  async function copy() {
    await navigator.clipboard.writeText(json);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  }

  return (
    <div className="structured-tool-output">
      <div className="structured-tool-head">
        <span><Icon name="database" size={12} /> Structured output</span>
        {serverName && <code>{serverName}</code>}
        {contentType && <code>{contentType}</code>}
        <button onClick={copy}><Icon name={copied ? "check" : "copy"} size={11} /> {copied ? "Copied" : "Copy"}</button>
      </div>
      <div className="structured-tool-rows">
        {rows.slice(0, 80).map(([key, item]) => (
          <div className="structured-tool-row" key={key}>
            <span>{key}</span>
            <pre>{scalar(item)}</pre>
          </div>
        ))}
      </div>
      <details>
        <summary>Raw JSON</summary>
        <pre>{json}</pre>
      </details>
    </div>
  );
}
