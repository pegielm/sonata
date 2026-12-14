import { useEffect, useRef, useState } from "react";
import { useConfirm, usePrompt, useToasts, answerConfirm, answerPrompt, setConfirmOption, type PromptOpts } from "../toast";
import { Icon } from "./icons";
import { Button } from "./ui/Primitives";

export function ToastHost() {
  const toasts = useToasts();
  const confirm = useConfirm();
  const prompt = usePrompt();

  return (
    <>
      <div className="toast-stack" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast-${t.kind}`}>
            {t.kind === "success" && <Icon name="check" size={14} />}
            {t.kind === "warn" && <Icon name="warning" size={14} />}
            {t.kind === "error" && <Icon name="close" size={14} />}
            <span>{t.message}</span>
          </div>
        ))}
      </div>

      {confirm && (
        <div className="modal-overlay">
          <div
            className="confirm-box"
            role="alertdialog"
            aria-modal="true"
            aria-labelledby="dlg-confirm-title"
            aria-describedby="dlg-confirm-body"
          >
            <h2 className="confirm-head" id="dlg-confirm-title">{confirm.title}</h2>
            <div className="confirm-body" id="dlg-confirm-body">{confirm.message}</div>
            {confirm.option && (
              <label className="confirm-option" title={confirm.option.hint}>
                <input
                  type="checkbox"
                  defaultChecked={!!confirm.option.checked}
                  onChange={(e) => setConfirmOption(e.target.checked)}
                />
                <span>{confirm.option.label}</span>
              </label>
            )}
            <div className="confirm-foot">
              <Button onClick={() => answerConfirm(false)}>{confirm.cancelLabel ?? "Cancel"}</Button>
              <Button
                variant="primary"
                className={confirm.danger ? "dlg-danger" : undefined}
                onClick={() => answerConfirm(true)}
              >
                {confirm.confirmLabel ?? "Confirm"}
              </Button>
            </div>
          </div>
        </div>
      )}

      {prompt && <PromptDialog opts={prompt} />}
    </>
  );
}

/** The prompt input lives in its own component (keyed by title+value in the parent) so its local text
 *  state initializes cleanly from the request and never leaks between two prompts. */
function PromptDialog({ opts }: { opts: PromptOpts }) {
  const [value, setValue] = useState(opts.value ?? "");
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    // focus + select the initial text so a rename is one keystroke away
    const el = inputRef.current;
    if (el) {
      el.focus();
      el.select();
    }
  }, []);

  function submit() {
    answerPrompt(value);
  }

  return (
    <div className="modal-overlay" onMouseDown={() => answerPrompt(null)}>
      <div
        className="confirm-box"
        role="dialog"
        aria-modal="true"
        aria-labelledby="dlg-prompt-title"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <h2 className="confirm-head" id="dlg-prompt-title">{opts.title}</h2>
        {opts.message && <div className="confirm-body">{opts.message}</div>}
        <input
          ref={inputRef}
          className="confirm-input"
          aria-labelledby="dlg-prompt-title"
          value={value}
          placeholder={opts.placeholder}
          spellCheck={false}
          onChange={(e) => setValue(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              submit();
            } else if (e.key === "Escape") {
              e.preventDefault();
              answerPrompt(null);
            }
          }}
        />
        <div className="confirm-foot">
          <Button onClick={() => answerPrompt(null)}>{opts.cancelLabel ?? "Cancel"}</Button>
          <Button variant="primary" onClick={submit}>{opts.confirmLabel ?? "OK"}</Button>
        </div>
      </div>
    </div>
  );
}
