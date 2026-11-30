import React from 'react';
import { Screen, Header, PhysicalCard, Section, AppGrid } from '../kit';
import { community as c } from '../data';

export default function C2CardDetail({ go }: { go: (id: string) => void }) {
  return (
    <Screen header={<Header back="My Cards" onBack={() => go('C1')} icons onIcon={(w) => go(w === 'messages' ? 'M1' : 'S1')} />}>
      <PhysicalCard community={c.name} type={c.cardType} holder={c.holder} granter={`From ${c.granter}`}
        onVerified={() => go('C3')} onGranter={() => go('C11')} onInfo={() => go('C3')} />
      <Section title="What this card unlocks">
        <AppGrid items={[...c.sites.map((s) => ({ name: s.name, onPress: () => go('L1') })), ...c.links.map((l) => ({ name: l.name }))]} onAdd={() => go('C12')} />
      </Section>
    </Screen>
  );
}
