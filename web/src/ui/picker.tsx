"use client";

import { useDeferredValue, useId, useMemo, useState } from "react";

export type Option = { key: string; title: string; note: string };

/** A text box that suggests entries from a list and hands back the chosen one. */
export function Picker({ label, placeholder, find, onPick, empty }: { label: string; placeholder: string; find: (query: string) => Option[]; onPick: (key: string) => void; empty: string }) {
  const id = useId();
  const [value, setValue] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const query = useDeferredValue(value.trim());
  const options = useMemo(() => (query.length >= 2 ? find(query) : []), [find, query]);
  const show = open && query.length >= 2;
  const take = (key: string) => {
    onPick(key);
    setValue("");
    setOpen(false);
  };
  return (
    <div className="picker" onBlur={(event) => !event.currentTarget.contains(event.relatedTarget) && setOpen(false)}>
      <input
        type="text" role="combobox" aria-label={label} aria-expanded={show && options.length > 0} aria-controls={id} aria-autocomplete="list" aria-activedescendant={show && options[active] ? `${id}-${active}` : undefined}
        autoComplete="off" spellCheck={false} placeholder={placeholder} value={value} onFocus={() => setOpen(true)}
        onChange={(event) => {
          setValue(event.target.value);
          setActive(0);
          setOpen(true);
        }}
        onKeyDown={(event) => {
          if (event.key === "Escape") setOpen(false);
          else if (event.key === "Enter") {
            event.preventDefault();
            if (options[active]) take(options[active].key);
          } else if (options.length && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
            event.preventDefault();
            setActive((active + (event.key === "ArrowDown" ? 1 : options.length - 1)) % options.length);
          }
        }}
      />
      {show ? (
        <div className="finder-list">
          <ul id={id} role="listbox" aria-label="Suggestions">
            {options.map((option, at) => (
              <li key={option.key} id={`${id}-${at}`} role="option" aria-selected={at === active} onPointerDown={(event) => event.preventDefault()} onClick={() => take(option.key)}>
                <span><strong>{option.title}</strong> <span>{option.note}</span></span>
              </li>
            ))}
          </ul>
          {options.length ? null : <p>{empty}</p>}
        </div>
      ) : null}
    </div>
  );
}
