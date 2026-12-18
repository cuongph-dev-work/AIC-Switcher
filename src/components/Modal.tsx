import { useEffect, useId, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import {
  isFocusableCandidate,
  isTopModalElement,
  pickModalRestoreTarget,
  registerModalElement,
  unregisterModalElement,
} from "../utils/opsControllers";

interface ModalProps {
  title: string;
  subtitle?: string;
  testId: string;
  variant?: "dialog" | "drawer";
  dialogClassName?: string;
  onClose: () => void;
  onEscape?: () => void;
  closeDisabled?: boolean;
  closeButtonTestId?: string;
  closeButtonAriaLabel?: string;
  keepCloseButtonWhenDisabled?: boolean;
  closeOnBackdrop?: boolean;
  initialFocusSelector?: string;
  returnFocusElement?: HTMLElement | null;
  fallbackFocusTarget?: HTMLElement | null;
  fallbackFocusTargets?: ReadonlyArray<HTMLElement | null | undefined>;
  children: ReactNode;
  footer?: ReactNode;
}

const openModalElements: HTMLElement[] = [];

const FOCUSABLE_SELECTOR = [
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "a[href]",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

function isFocusableElement(
  el: HTMLElement | null | undefined,
): el is HTMLElement {
  if (!el) return false;
  return isFocusableCandidate({
    isConnected: el.isConnected,
    disabled: "disabled" in el && Boolean((el as HTMLButtonElement).disabled),
    isBodyOrRoot: el === document.body || el === document.documentElement,
  });
}

export function Modal({
  title,
  subtitle,
  testId,
  variant = "dialog",
  dialogClassName,
  onClose,
  onEscape,
  closeDisabled = false,
  closeButtonTestId,
  closeButtonAriaLabel,
  keepCloseButtonWhenDisabled = false,
  closeOnBackdrop = true,
  initialFocusSelector,
  returnFocusElement,
  fallbackFocusTarget,
  fallbackFocusTargets,
  children,
  footer,
}: ModalProps) {
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const onEscapeRef = useRef(onEscape);
  onEscapeRef.current = onEscape;
  const closeDisabledRef = useRef(closeDisabled);
  closeDisabledRef.current = closeDisabled;
  const returnFocusRef = useRef<HTMLElement | null>(returnFocusElement ?? null);
  returnFocusRef.current = returnFocusElement ?? returnFocusRef.current;
  const fallbackFocusTargetsRef = useRef<ReadonlyArray<HTMLElement | null | undefined>>([]);
  fallbackFocusTargetsRef.current =
    fallbackFocusTargets ?? (fallbackFocusTarget ? [fallbackFocusTarget] : []);

  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null;
    if (!returnFocusRef.current && isFocusableElement(previouslyFocused)) {
      returnFocusRef.current = previouslyFocused;
    }
    const dialog = dialogRef.current;

    if (dialog) {
      registerModalElement(openModalElements, dialog);
      const preferred = initialFocusSelector
        ? dialog.querySelector<HTMLElement>(initialFocusSelector)
        : null;
      const focusables = dialog.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR);
      const target = preferred ?? focusables[0] ?? dialog;
      target.focus();
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (dialog && !isTopModalElement(openModalElements, dialog)) {
        return;
      }
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        if (onEscapeRef.current) {
          onEscapeRef.current();
          return;
        }
        if (closeDisabledRef.current) {
          return;
        }
        onCloseRef.current();
        return;
      }
      if (event.key !== "Tab" || !dialog) {
        return;
      }
      const focusables = Array.from(
        dialog.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);

      if (focusables.length === 0) {
        event.preventDefault();
        dialog.focus();
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const current = document.activeElement as HTMLElement | null;

      if (event.shiftKey) {
        if (!current || current === first || !dialog.contains(current)) {
          event.preventDefault();
          last.focus();
        }
      } else if (!current || current === last || !dialog.contains(current)) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", handleKeyDown, true);
    return () => {
      document.removeEventListener("keydown", handleKeyDown, true);
      if (dialog) {
        unregisterModalElement(openModalElements, dialog);
      }
      const parentModal = openModalElements[openModalElements.length - 1] ?? null;
      const fallbackFocusableInParent = parentModal?.isConnected
        ? parentModal.querySelector<HTMLElement>(FOCUSABLE_SELECTOR) ?? parentModal
        : null;
      const restoreTarget = pickModalRestoreTarget(
        [
          returnFocusRef.current,
          ...fallbackFocusTargetsRef.current,
          fallbackFocusableInParent,
          previouslyFocused,
        ],
        isFocusableElement,
      );
      restoreTarget?.focus();
    };
  }, [initialFocusSelector]);

  const isDrawer = variant === "drawer";

  return (
    <div
      className={`modal-backdrop ${isDrawer ? "modal-backdrop--drawer" : ""}`}
      onMouseDown={(e) => {
        if (closeOnBackdrop && !closeDisabled && e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        ref={dialogRef}
        className={`modal-dialog ${isDrawer ? "modal-dialog--drawer" : ""}${dialogClassName ? ` ${dialogClassName}` : ""}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        data-testid={testId}
        tabIndex={-1}
      >
        <div className="modal-header">
          <div className="modal-title-group">
            <h2 id={titleId} className="modal-title">
              {title}
            </h2>
            {subtitle ? <p className="modal-subtitle">{subtitle}</p> : null}
          </div>
          {!closeDisabled || keepCloseButtonWhenDisabled ? (
            <button
              type="button"
              className="icon-btn icon-btn--ghost"
              data-testid={closeButtonTestId}
              aria-label={closeButtonAriaLabel ?? "Close dialog"}
              disabled={closeDisabled}
              onClick={onClose}
            >
              <X size={15} />
            </button>
          ) : null}
        </div>
        <div className="modal-body">{children}</div>
        {footer ? <div className="modal-footer">{footer}</div> : null}
      </div>
    </div>
  );
}
