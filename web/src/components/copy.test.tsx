import { afterEach, expect, it, vi } from "vitest";

import { copyText } from "@/components/common";

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = "";
  Reflect.deleteProperty(document, "execCommand");
});

it("copies without navigator.clipboard, from inside the open dialog", async () => {
  vi.stubGlobal("navigator", { ...navigator, clipboard: undefined });
  document.body.innerHTML = `<div role="dialog"><button>Copy</button></div>`;
  const button = document.querySelector("button")!;
  button.focus();
  let copied: string | undefined;
  let inDialog = false;
  Object.defineProperty(document, "execCommand", {
    configurable: true,
    value: () => {
      const area = document.activeElement as HTMLTextAreaElement;
      copied = area.value.slice(area.selectionStart, area.selectionEnd);
      inDialog = !!area.closest("[role=dialog]");
      return true;
    },
  });
  await expect(copyText("[Interface]\nPrivateKey = x\n")).resolves.toBe(true);
  expect(copied).toBe("[Interface]\nPrivateKey = x\n");
  expect(inDialog).toBe(true);
  // Nothing secret stays in the page, and the keyboard focus returns.
  expect(document.querySelector("textarea")).toBeNull();
  expect(document.activeElement).toBe(button);
});
