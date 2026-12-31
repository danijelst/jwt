import { useId, useRef, useState, type FormEvent, type ReactNode, type Ref } from "react";
import { fieldKind, fromFieldText, initialJson, toFieldText, type FieldKind } from "./jwt/claimFields.ts";
import { isTimeClaim, KNOWN_CLAIMS, meaningOf, relative, timeProblem } from "./jwt/claims.ts";
import { readFields, removeField, setField, setFieldJson, tryParseObject } from "./jwt/json.ts";

const NEW_KINDS: [FieldKind, string][] = [
  ["text", "Text"],
  ["number", "Number"],
  ["boolean", "True / false"],
  ["list", "List of texts"],
  ["json", "JSON"],
];

const HINTS: Partial<Record<FieldKind, string>> = { list: "One entry per line", json: "JSON value" };

const PROBLEMS: Partial<Record<FieldKind, string>> = {
  time: "Enter a full date and time.",
  number: "Enter a number, with a point for decimals.",
  json: "This is not valid JSON.",
};

interface Props {
  payload: string;
  onChange: (payload: string) => void;
  now: number;
}

/** Edits the claims in the payload text. The text stays the only source, the form only holds unfinished input. */
export function ClaimsForm({ payload, onChange, now }: Props) {
  const heading = useRef<HTMLHeadingElement>(null);
  const [added, setAdded] = useState<string>();
  const text = payload.trim() ? payload : "{}";
  const seconds = Math.floor(now);

  if (!tryParseObject(text)) {
    return (
      <Frame heading={heading}>
        <p className="mt-1 text-sm text-soft">Fix the JSON above to edit the claims here.</p>
      </Frame>
    );
  }

  const fields = readFields(text);
  const preset = (label: string, name: string, value: number) => (
    <button className="button" onClick={() => onChange(setField(text, name, value))}>
      {label}
    </button>
  );

  return (
    <Frame heading={heading}>
      <div className="mt-2 flex flex-wrap gap-2">
        {preset("Issued now", "iat", seconds)}
        {preset("Expires in 1 hour", "exp", seconds + 3600)}
        {preset("Expired", "exp", seconds - 3600)}
      </div>
      {fields.size > 0 && (
        <ul className="mt-2">
          {[...fields].map(([name, json]) => (
            <ClaimRow
              key={name}
              name={name}
              json={json}
              now={now}
              autoFocus={name === added}
              onChange={(next) => onChange(setFieldJson(text, name, next))}
              onRemove={() => {
                onChange(removeField(text, name));
                setAdded(undefined);
                heading.current?.focus();
              }}
            />
          ))}
        </ul>
      )}
      <AddClaim
        taken={fields}
        onAdd={(name, kind) => {
          onChange(setFieldJson(text, name, initialJson(name, kind, now)));
          setAdded(name);
        }}
      />
    </Frame>
  );
}

function Frame({ heading, children }: { heading: Ref<HTMLHeadingElement>; children: ReactNode }) {
  return (
    <div className="border-t border-line p-3">
      <h3 ref={heading} tabIndex={-1} className="font-bold">
        Claims
      </h3>
      {children}
    </div>
  );
}

interface RowProps {
  name: string;
  json: string;
  now: number;
  autoFocus: boolean;
  onChange: (json: string) => void;
  onRemove: () => void;
}

function ClaimRow({ name, json, now, autoFocus, onChange, onRemove }: RowProps) {
  const id = useId();
  // The draft only counts while the payload still holds the value it belongs to.
  const [draft, setDraft] = useState<{ text: string; json: string; valid: boolean }>();
  const current = draft?.json === json ? draft : undefined;
  const kind = fieldKind(name, json);
  const value = current?.text ?? toFieldText(kind, json);
  const invalidTime = kind === "time" ? timeProblem(JSON.parse(json)) : undefined;
  const problem = current && !current.valid ? PROBLEMS[kind] : invalidTime;
  const meaning = meaningOf(name);

  function edit(text: string) {
    const next = fromFieldText(kind, text);
    setDraft({ text, json: next ?? json, valid: next !== null });
    if (next !== null && next !== json) onChange(next);
  }

  const field = {
    id,
    className: "field",
    value,
    autoFocus,
    "aria-describedby": `${id}-note`,
    "aria-invalid": !!problem,
    onBlur: () => current?.valid && setDraft(undefined),
    autoComplete: "off",
    spellCheck: false,
  };

  let input: ReactNode;
  if (kind === "time") {
    input = <input {...field} type="datetime-local" step={1} max="9999-12-31T23:59:59" onChange={(e) => edit(e.target.value)} />;
  } else if (kind === "number") {
    input = <input {...field} type="text" inputMode="decimal" onChange={(e) => edit(e.target.value)} />;
  } else if (kind === "boolean") {
    input = (
      <select {...field} value={json} onChange={(e) => onChange(e.target.value)}>
        <option value="true">true</option>
        <option value="false">false</option>
      </select>
    );
  } else {
    input = (
      <textarea
        {...field}
        className={`field block resize-none field-sizing-content ${kind === "json" ? "font-mono [font-stretch:75%]" : ""}`}
        rows={1}
        autoCapitalize="off"
        onChange={(e) => edit(e.target.value)}
        // An accidental Enter should not write a line break into the claim.
        onKeyDown={(e) => kind === "text" && e.key === "Enter" && !e.shiftKey && e.preventDefault()}
      />
    );
  }

  return (
    <li className="py-1.5">
      <div className="flex items-center justify-between gap-3">
        <label id={`${id}-label`} htmlFor={id} className="min-w-0 text-sm">
          <span className="font-bold wrap-anywhere">{name}</span>
          {meaning && <span className="ml-2 text-soft">{meaning}</span>}
        </label>
        {/* Not an aria-label: Rybbit records those, and claim names should not leave the browser. */}
        <button
          id={`${id}-remove`}
          className="-mr-2 min-h-10 shrink-0 px-2 text-sm font-medium underline underline-offset-4"
          aria-labelledby={`${id}-remove ${id}-label`}
          onClick={onRemove}
        >
          Remove
        </button>
      </div>
      {input}
      <div id={`${id}-note`} className="text-sm">
        {problem ? (
          <p className="mt-1 font-medium text-alert">
            {problem}
            {invalidTime && <span className="block wrap-anywhere">Current value: {json}</span>}
          </p>
        ) : kind === "time" ? (
          <p className="mt-1 text-soft">{relative(Number(json) - now)}, shown in your local time</p>
        ) : (
          HINTS[kind] && <p className="mt-1 text-soft">{HINTS[kind]}</p>
        )}
      </div>
    </li>
  );
}

function AddClaim({ taken, onAdd }: { taken: Map<string, string>; onAdd: (name: string, kind: FieldKind) => void }) {
  const id = useId();
  const [input, setInput] = useState("");
  const [kind, setKind] = useState<FieldKind>("text");
  const name = input.trim();
  const exists = taken.has(name);
  const isTime = isTimeClaim(name);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (!name || exists) return;
    onAdd(name, kind);
    setInput("");
    setKind("text");
  }

  return (
    <form className="mt-3 border-t border-line pt-3" onSubmit={submit}>
      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-32 flex-1">
          <label htmlFor={`${id}-name`} className="text-sm font-medium">
            New claim
          </label>
          <input
            id={`${id}-name`}
            className="field mt-1"
            list={`${id}-known`}
            placeholder="Name"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            aria-describedby={`${id}-problem`}
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
          />
          <datalist id={`${id}-known`}>
            {KNOWN_CLAIMS.filter((known) => !taken.has(known)).map((known) => (
              <option key={known} value={known} />
            ))}
          </datalist>
        </div>
        <div className="min-w-32 flex-1">
          <label htmlFor={`${id}-kind`} className="text-sm font-medium">
            Type
          </label>
          <select
            id={`${id}-kind`}
            className="field mt-1 disabled:opacity-60"
            value={isTime ? "time" : kind}
            disabled={isTime}
            onChange={(e) => setKind(e.target.value as FieldKind)}
          >
            {isTime && <option value="time">Date and time</option>}
            {NEW_KINDS.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </div>
        <button className="button min-h-[2.625rem] disabled:opacity-60" disabled={!name || exists}>
          Add claim
        </button>
      </div>
      <div id={`${id}-problem`} aria-live="polite">
        {exists && <p className="mt-1 text-sm font-medium text-alert">“{name}” is already in the payload.</p>}
      </div>
    </form>
  );
}
