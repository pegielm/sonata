// Lightweight toast + confirm dialogs — replaces window.alert/confirm/prompt in the UI layer.

import { useSyncExternalStore } from "react";

export type ToastKind = "info" | "success" | "warn" | "error";

export interface Toast {
  id: number;
  kind: ToastKind;
  message: string;
}

export interface ConfirmOpts {
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  /** One optional checkbox under the message (e.g. "Stop only this agent"). Read it with confirmWithOption. */
  option?: { label: string; checked?: boolean; hint?: string };
}

export interface PromptOpts {
  title: string;
  message?: string;
  value?: string; // initial text
  placeholder?: string;
  confirmLabel?: string;
  cancelLabel?: string;
}

let toastSeq = 1;
let toasts: Toast[] = [];
let confirmState: (ConfirmOpts & { resolve: (v: boolean) => void }) | null = null;
let promptState: (PromptOpts & { resolve: (v: string | null) => void }) | null = null;
const listeners = new Set<() => void>();

function emit() {
  listeners.forEach((l) => l());
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

function getToastSnap() {
  return toasts;
}

function getConfirmSnap() {
  return confirmState;
}

function getPromptSnap() {
  return promptState;
}

export function toast(message: string, kind: ToastKind = "info", ms = 4200) {
  const id = toastSeq++;
  toasts = [...toasts, { id, kind, message }];
  emit();
  window.setTimeout(() => {
    toasts = toasts.filter((t) => t.id !== id);
    emit();
  }, ms);
}

export function confirm(opts: ConfirmOpts): Promise<boolean> {
  return new Promise((resolve) => {
    confirmState = { ...opts, resolve };
    emit();
  });
}

export function answerConfirm(yes: boolean) {
  if (!confirmState) return;
  confirmState.resolve(yes);
  confirmState = null;
  emit();
}

let confirmOption = false;
/** The dialog reports its checkbox here as the operator toggles it. */
export function setConfirmOption(checked: boolean) {
  confirmOption = checked;
}
/** A confirm dialog with its optional checkbox: resolves to whether it was confirmed and the box's state. */
export async function confirmWithOption(opts: ConfirmOpts): Promise<{ ok: boolean; option: boolean }> {
  confirmOption = !!opts.option?.checked;
  const ok = await confirm(opts);
  return { ok, option: confirmOption };
}

/** Themed replacement for window.prompt — resolves to the entered string, or null on cancel. */
export function prompt(opts: PromptOpts): Promise<string | null> {
  return new Promise((resolve) => {
    promptState = { ...opts, resolve };
    emit();
  });
}

export function answerPrompt(value: string | null) {
  if (!promptState) return;
  promptState.resolve(value);
  promptState = null;
  emit();
}

export function useToasts(): Toast[] {
  return useSyncExternalStore(subscribe, getToastSnap);
}

export function useConfirm() {
  return useSyncExternalStore(subscribe, getConfirmSnap);
}

export function usePrompt() {
  return useSyncExternalStore(subscribe, getPromptSnap);
}
