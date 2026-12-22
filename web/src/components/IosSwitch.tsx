import React from "react";

interface IosSwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: React.ReactNode;
  description?: React.ReactNode;
  disabled?: boolean;
  align?: "center" | "start";
}

export const IosSwitch: React.FC<IosSwitchProps> = ({
  checked,
  onChange,
  label,
  description,
  disabled = false,
  align = "center",
}) => {
  return (
    <label
      className={`hp-switch-row ${disabled ? "disabled" : ""}`}
      style={{ alignItems: align === "start" ? "flex-start" : "center" }}
    >
      <span className="hp-switch">
        <input
          type="checkbox"
          role="switch"
          aria-checked={checked}
          checked={checked}
          disabled={disabled}
          onChange={(e) => onChange(e.target.checked)}
        />
        <span className="hp-switch-track">
          <span className="hp-switch-thumb" />
        </span>
      </span>
      {(label || description) && (
        <span className="hp-switch-copy">
          {label && <span className="hp-switch-label">{label}</span>}
          {description && <span className="hp-switch-desc">{description}</span>}
        </span>
      )}
    </label>
  );
};
