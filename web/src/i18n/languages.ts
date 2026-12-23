/**
 * The panel's languages, discovered from src/i18n/locales/<code>.json: adding a
 * language is adding one file (see CONTRIBUTING.md, Translations). Only each file's
 * "meta" block is bundled here (a few bytes per language); the translations
 * themselves load on demand (see ./index.ts).
 *
 * No i18next import: the API docs page uses this module too.
 */
import type { components } from "@/api/schema";

/** The "meta" block at the top of every locale file. */
export interface LocaleMeta {
  /** The language's own name, shown in the language menu ("Deutsch"). */
  name: string;
  /** BCP 47 tag for <html lang> ("zh-Hans"); defaults to the file name. */
  htmlLang?: string;
  /** Text direction for <html dir>; defaults to "ltr". */
  dir?: "ltr" | "rtl";
}

export interface LanguageInfo {
  code: string;
  name: string;
  htmlLang: string;
  dir: "ltr" | "rtl";
}

/** Built in and used for anything a translation lacks. */
export const DEFAULT_LANGUAGE = "en";

const metas = import.meta.glob<LocaleMeta>("./locales/*.json", { eager: true, import: "meta" });

const codeOf = (path: string) => path.replace(/^.*\//, "").replace(/\.json$/, "");

/** Every language, English first, then by code. */
export const LANGUAGES: readonly LanguageInfo[] = Object.entries(metas)
  .map(([path, meta]): LanguageInfo => {
    const code = codeOf(path);
    return { code, name: meta?.name || code, htmlLang: meta?.htmlLang || code, dir: meta?.dir === "rtl" ? "rtl" : "ltr" };
  })
  .sort((a, b) => (a.code === DEFAULT_LANGUAGE ? -1 : b.code === DEFAULT_LANGUAGE ? 1 : a.code.localeCompare(b.code)));

export const SUPPORTED_LANGUAGES: readonly string[] = LANGUAGES.map((l) => l.code);

export type Language = string;

const byCode = new Map(LANGUAGES.map((l) => [l.code, l]));

/**
 * The first supported language among tags such as a stored choice and
 * navigator.language: "zh-CN" → "zh", "pt-BR" → "pt-BR" when that file
 * exists, else "pt". Falls back to English.
 */
export function matchLanguage(...tags: (string | null | undefined)[]): Language {
  for (const tag of tags) {
    const found = findLanguage(tag);
    if (found) return found;
  }
  return DEFAULT_LANGUAGE;
}

/** The supported language for one tag, or undefined. */
export function findLanguage(tag: string | null | undefined): Language | undefined {
  if (!tag) return undefined;
  const lower = tag.toLowerCase();
  const exact = LANGUAGES.find((l) => l.code.toLowerCase() === lower);
  if (exact) return exact.code;
  const primary = lower.split(/[-_]/)[0] ?? "";
  return byCode.has(primary) ? primary : undefined;
}

/** The language's own name for menus; the code when unknown. */
export function languageName(code: string): string {
  return byCode.get(code)?.name ?? code;
}

/** The <html lang> value for a language code. */
export function htmlLang(code: string): string {
  return byCode.get(code)?.htmlLang ?? code;
}

/** The <html dir> value for a language code, defaulting to "ltr". */
export function htmlDir(code: string): "ltr" | "rtl" {
  return byCode.get(code)?.dir ?? "ltr";
}

/**
 * Languages the server can write e-mails in (internal/mail templates, the
 * locale enums in api/openapi.yaml). Separate from the UI languages: a UI
 * translation does not bring e-mail templates with it.
 */
export type EmailLanguage = components["schemas"]["EmailSettings"]["default_locale"];
export const EMAIL_LANGUAGES = ["en", "ru", "de", "zh", "ar", "es", "hu", "tr"] as const satisfies readonly EmailLanguage[];
// Fails to compile when api/openapi.yaml gains an e-mail locale this list lacks.
const emailLanguagesComplete: Exclude<EmailLanguage, (typeof EMAIL_LANGUAGES)[number]> extends never ? true : never = true;
void emailLanguagesComplete;
