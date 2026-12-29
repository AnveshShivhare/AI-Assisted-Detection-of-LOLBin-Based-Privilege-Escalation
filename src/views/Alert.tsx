import { useEffect, useState } from 'react';
import type { AlertDossier } from '../siem/dossiers';
import { AlertDetail } from '../ui/AlertDetail';
import { api, messageOf } from '../ui/api';
import { clock, day } from '../ui/format';
import { CopyButton, Notice, PageHeader, ProvenanceBadge } from '../ui/parts';

/** One saved alert on its own page. The link inside every SIEM alert opens it. */
export function AlertView({ id }: { id: string }) {
  const [dossier, setDossier] = useState<AlertDossier | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let current = true;
    api.alert(id).then(
      (d) => current && setDossier(d),
      (e) => current && setError(messageOf(e))
    );
    return () => {
      current = false;
    };
  }, [id]);
  const { alert } = dossier ?? {};
  return (
    <>
      <PageHeader
        title="Saved alert"
        lead={alert ? `${alert.host}, ${day(alert.event.timestamp)} at ${clock(alert.event.timestamp)} UTC` : id}
      >
        {alert && <ProvenanceBadge value={alert.provenance} />}
        {alert && <CopyButton text={location.href} label="Copy link" />}
        <a className="button" href="#live">
          Back to Live feed
        </a>
      </PageHeader>
      {error && <Notice tone="error">{error}</Notice>}
      {dossier && <AlertDetail dossier={dossier} />}
    </>
  );
}
