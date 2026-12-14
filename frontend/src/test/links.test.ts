import { describe, expect, it } from "vitest";
import { vscodeFileHref } from "../links";

describe("vscodeFileHref", () => {
  it("links plain absolute paths and escapes URL-significant characters", () => {
    expect(vscodeFileHref("/home/u/ws/outputs/poc.py")).toBe("vscode://file//home/u/ws/outputs/poc.py");
    expect(vscodeFileHref("C:\\ws\\a b.py")).toBe("vscode://file/C:/ws/a%20b.py");
    expect(vscodeFileHref("/ws/x?windowId=1#y")).toBe("vscode://file//ws/x%3FwindowId=1%23y");
  });
  it("refuses relative, traversal and empty paths", () => {
    for (const p of ["", null, undefined, "poc.py", "/ws/../../etc/passwd", "/ws/a\nb"]) {
      expect(vscodeFileHref(p)).toBeNull();
    }
  });
});
