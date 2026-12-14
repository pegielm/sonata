import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { CodeBlock } from "./ui/CodeBlock";

/** Renders agent-authored markdown (report sections, finding detail/PoC/mitigation).
 * react-markdown does NOT render raw embedded HTML by default, so a `<script>` an agent emits shows as
 * literal text — the safe choice for content that transitively reflects untrusted target data. GFM adds
 * tables / fenced code / task lists. The `vscode://file/...` PoC link stays a plain <a> in VulnsView,
 * NOT inside markdown, because react-markdown's default URL transform strips non-http(s) schemes. */
export function Markdown({ text }: { text: string | null | undefined }) {
  return (
    <div className="md">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          code({ className, children, ...props }) {
            const language = /language-([\w-]+)/.exec(className || "")?.[1];
            const value = String(children).replace(/\n$/, "");
            if (language || value.includes("\n")) return <CodeBlock code={value} language={language} />;
            return <code className={className} {...props}>{children}</code>;
          },
          a({ href, children, ...props }) {
            const external = /^https?:\/\//i.test(href || "");
            return <a href={href} target={external ? "_blank" : undefined} rel={external ? "noreferrer" : undefined} {...props}>{children}</a>;
          },
        }}
      >
        {text ?? ""}
      </ReactMarkdown>
    </div>
  );
}
