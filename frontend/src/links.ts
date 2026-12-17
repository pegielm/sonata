/** `vscode://file/<path>` for a server-provided absolute path (the backend only returns paths inside the
 *  pentest workspace). Characters that would change the URL's meaning (`?`, `#`) are escaped, and anything
 *  that is not a plain absolute path yields null (no link). */
export function vscodeFileHref(path: string | null | undefined): string | null {
  const p = (path ?? "").trim();
  if (!p || /[\u0000-\u001f]/.test(p)) return null;
  const isAbs = p.startsWith("/") || /^[A-Za-z]:[\\/]/.test(p);
  if (!isAbs || /(^|[\\/])\.\.([\\/]|$)/.test(p)) return null;
  return `vscode://file/${encodeURI(p.replace(/\\/g, "/")).replace(/\?/g, "%3F").replace(/#/g, "%23")}`;
}
