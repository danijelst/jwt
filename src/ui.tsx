import { useId, useState, type KeyboardEvent, type ReactNode } from "react";
import type { Validity } from "./jwt/claims.ts";

/** The width from which on token and parts stand side by side. Matches Tailwind's lg. */
export const isWide = () => matchMedia("(min-width: 64rem)").matches;

export type Outcome = "good" | "bad" | "open";

const OUTCOME = {
  good: { color: "text-valid", icon: "M3 8.5 6.5 12 13 4.5" },
  bad: { color: "text-broken", icon: "M4 4l8 8M12 4l-8 8" },
  open: { color: "text-ink", icon: undefined },
};

/** The only place, next to input errors, that uses green and red. */
export function Result({ text, outcome, validity }: { text: string; outcome: Outcome; validity: Validity | null }) {
  const { color, icon } = OUTCOME[outcome];
  const late = validity && validity.state !== "active" && validity.state !== "no-expiry";
  return (
    <div id="result" className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
      <p role="status" className={`text-lg font-bold ${color}`}>
        {icon && (
          <svg viewBox="0 0 16 16" aria-hidden="true" className="mr-1.5 inline size-4 -translate-y-px fill-none stroke-current stroke-[2.5]">
            <path d={icon} />
          </svg>
        )}
        {text}
      </p>
      {validity && <p className={late ? "font-bold text-broken" : "text-soft"}>{validity.message}</p>}
    </div>
  );
}

interface Tab {
  id: string;
  label: string;
  /** Marks a tab whose content needs a correction, since it may be out of sight. */
  problem?: boolean;
}

interface TabsProps {
  label: string;
  tabs: Tab[];
  selected: string;
  onSelect: (id: string) => void;
  /** Tab and panel ids are `${prefix}-${id}-tab` and `${prefix}-${id}`. */
  prefix: string;
  className?: string;
}

export function Tabs({ label, tabs, selected, onSelect, prefix, className = "" }: TabsProps) {
  function move(event: KeyboardEvent) {
    const index = tabs.findIndex((tab) => tab.id === selected);
    const last = tabs.length - 1;
    let next: number;
    if (event.key === "ArrowRight") next = index === last ? 0 : index + 1;
    else if (event.key === "ArrowLeft") next = index === 0 ? last : index - 1;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = last;
    else return;
    event.preventDefault();
    const { id } = tabs[next]!;
    onSelect(id);
    document.getElementById(`${prefix}-${id}-tab`)?.focus();
  }
  return (
    <div role="tablist" aria-label={label} className={`flex gap-5 border-b border-line ${className}`} onKeyDown={move}>
      {tabs.map(({ id, label, problem }) => (
        <button
          key={id}
          id={`${prefix}-${id}-tab`}
          role="tab"
          className="tab"
          aria-selected={id === selected}
          aria-controls={`${prefix}-${id}`}
          tabIndex={id === selected ? 0 : -1}
          onClick={() => onSelect(id)}
        >
          {label}
          {problem && (
            <span className="text-broken">
              <span aria-hidden="true"> !</span>
              <span className="sr-only">, needs a correction</span>
            </span>
          )}
        </button>
      ))}
    </div>
  );
}

export interface Part {
  id: string;
  title: string;
  /** Color of the thin line, the same as this part has in the token. */
  line: string;
  /** One sentence on what this part is for. */
  note: string;
  copy?: string;
  problem?: boolean;
  content: ReactNode;
}

/** The parts of a token: one below the other on wide screens, behind tabs on narrow ones. */
export function Parts({ parts, initial }: { parts: Part[]; initial: string }) {
  const prefix = useId();
  const [selected, setSelected] = useState(initial);
  return (
    <>
      <Tabs
        label="Parts of the token"
        tabs={parts.map(({ id, title, problem }) => ({ id, label: title, problem }))}
        selected={selected}
        onSelect={setSelected}
        prefix={prefix}
        className="mb-5 lg:hidden"
      />
      <div className="space-y-10">
        {parts.map(({ id, title, line, note, copy, content }) => (
          <section
            key={id}
            id={`${prefix}-${id}`}
            aria-label={title}
            className={`border-l-3 pl-4 lg:pl-5 ${line} ${id === selected ? "" : "max-lg:hidden"}`}
          >
            <div className="flex items-start justify-between gap-4">
              <div>
                <h2 className="text-lg leading-snug font-bold max-lg:sr-only">{title}</h2>
                <p className="text-sm text-soft">{note}</p>
              </div>
              {copy !== undefined && <CopyButton text={copy} label="Copy" name={`Copy ${title.toLowerCase()}`} plain />}
            </div>
            <div className="mt-3">{content}</div>
          </section>
        ))}
      </div>
    </>
  );
}

export function CopyButton({ text, label, name, plain }: { text: string; label: string; name?: string; plain?: boolean }) {
  const [state, setState] = useState<"idle" | "done" | "failed">("idle");
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("done");
    } catch {
      setState("failed");
    }
    setTimeout(() => setState("idle"), 1800);
  }
  return (
    <button
      className={plain ? "plain -my-2" : "button"}
      onClick={copy}
      disabled={!text}
      aria-label={state === "idle" ? name : undefined}
    >
      <span aria-live="polite">{state === "done" ? "Copied" : state === "failed" ? "Copying blocked" : label}</span>
    </button>
  );
}
