import React from 'react';
import { Screen, Header, PhysicalCard, Section, TrustSteps, Button } from '../kit';
import { community as c, jo } from '../data';

// Someone else's card, opened from "Offered by" or "From". Shows only what the card shares.
export default function C11OthersCard({ go }: { go: (id: string) => void }) {
  return (
    <Screen header={<Header back="Back" onBack={() => go('back')} />}>
      <PhysicalCard community={c.name} type={jo.cardType} holder={jo.name} granter={`From ${jo.givenBy}`}
        fine={[
          { label: 'Name chosen by them' },
          { label: 'Holder since', value: jo.since },
          { label: jo.canDo },
          { label: 'Invited by', value: `${jo.givenBy}, ${jo.givenByTitle}` },
        ]} fineOpen />
      <Button label={`Message ${jo.name.split(' ')[0]}`} kind="secondary" />
      <Section title="How we know this card is real">
        <TrustSteps steps={[
          { title: `${jo.name}’s card`, detail: `${jo.cardType} · given ${jo.since}` },
          { title: `${c.name}’s card types`, detail: `Set up by ${jo.givenBy}`, trusted: true },
        ]} />
      </Section>
    </Screen>
  );
}
