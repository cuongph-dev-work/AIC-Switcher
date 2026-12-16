import { useCallback, useEffect, useRef, useState, type RefObject } from "react";

export interface UseRowActionMenuResult {
  openMenuId: string | null;
  menuContainerRef: RefObject<HTMLDivElement>;
  closeMenu: () => void;
  toggleMenu: (id: string) => void;
  registerMenuButton: (id: string) => (el: HTMLButtonElement | null) => void;
  getMenuButton: (id: string) => HTMLButtonElement | null;
}

export function useRowActionMenu(): UseRowActionMenuResult {
  const [openMenuId, setOpenMenuId] = useState<string | null>(null);
  const menuBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const menuContainerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!openMenuId) return;

    const handlePointerDown = (e: MouseEvent) => {
      if (
        menuContainerRef.current &&
        !menuContainerRef.current.contains(e.target as Node)
      ) {
        setOpenMenuId(null);
      }
    };

    const handleKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        const btn = menuBtnRefs.current[openMenuId];
        setOpenMenuId(null);
        btn?.focus();
      }
    };

    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [openMenuId]);

  const closeMenu = useCallback(() => {
    setOpenMenuId(null);
  }, []);

  const toggleMenu = useCallback((id: string) => {
    setOpenMenuId((prev) => (prev === id ? null : id));
  }, []);

  const registerMenuButton = useCallback(
    (id: string) => (el: HTMLButtonElement | null) => {
      if (el) {
        menuBtnRefs.current[id] = el;
      } else {
        delete menuBtnRefs.current[id];
      }
    },
    [],
  );

  const getMenuButton = useCallback((id: string): HTMLButtonElement | null => {
    return menuBtnRefs.current[id] ?? null;
  }, []);

  return {
    openMenuId,
    menuContainerRef,
    closeMenu,
    toggleMenu,
    registerMenuButton,
    getMenuButton,
  };
}
