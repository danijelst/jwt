import type { ReactNode } from "react";

interface Props {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  /** Eingefärbte Kopie von value. Der Text muss Zeichen für Zeichen übereinstimmen. */
  children: ReactNode;
  className?: string;
  placeholder?: string;
  describedBy?: string;
  invalid?: boolean;
}

export function OverlayEditor({ id, label, value, onChange, children, className = "", placeholder, describedBy, invalid }: Props) {
  return (
    <div className={`overlay ${className}`}>
      {/* Der Umbruch am Ende hält die Kopie so hoch wie das Textfeld. */}
      <pre aria-hidden="true">
        {children}
        {"\n"}
      </pre>
      <textarea
        id={id}
        aria-label={label}
        aria-describedby={describedBy}
        aria-invalid={invalid}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        rows={1}
        spellCheck={false}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
      />
    </div>
  );
}

const JSON_PART = /("(?:\\.|[^"\\])*")(\s*:)?|[^"]+|"/g;

export function JsonText({ text }: { text: string }) {
  return [...text.matchAll(JSON_PART)].map((m, i) =>
    m[1] === undefined ? (
      m[0]
    ) : (
      <span key={i}>
        <span className={m[2] ? "text-json-key" : "text-json-value"}>{m[1]}</span>
        {m[2]}
      </span>
    ),
  );
}
