import { useId, useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { X } from 'lucide-react';
import { useEscCloseTopmost } from '../../hooks/useEscClose';
import { useModalFocusTrap } from '../../hooks/useModalFocusTrap';
import { useModalScrollLock } from '../../hooks/useModalScrollLock';

export function CredentialDialog({ title, children, footer, busy = false, onClose }: {
  title: string;
  children: ReactNode;
  footer: ReactNode;
  busy?: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useModalFocusTrap(ref, true);
  useModalScrollLock(true);
  useEscCloseTopmost(!busy, onClose, ref);

  return createPortal(
    <div className="modal-overlay credential-dialog-overlay">
      <div className="modal credential-dialog" ref={ref} role="dialog" aria-modal="true"
        aria-labelledby={titleId} aria-busy={busy || undefined} tabIndex={-1}>
        <div className="modal-header">
          <h2 id={titleId}>{title}</h2>
          <button type="button" className="modal-close" onClick={onClose} disabled={busy}
            aria-label={t('common.close')}><X size={18} /></button>
        </div>
        <div className="modal-body credential-dialog-body">{children}</div>
        <div className="modal-footer">{footer}</div>
      </div>
    </div>, document.body,
  );
}
