import React, { useState } from 'react';
import { Screen, Header, T, Section, TrustSteps, HistoryItem, Row, Box, Button, NamePicker } from '../kit';
import { community as c, jo, history, myNames } from '../data';

export default function C3InfoHistory({ go }: { go: (id: string) => void }) {
  return (
    <Screen header={<Header back={c.name} onBack={() => go('back')} />}>
      <T s="title">Your {c.name} card</T>
      <Section title="How we know this card is real">
        <TrustSteps steps={[
          { title: 'Your card', detail: `${c.cardType} · given Nov 30` },
          { title: `${jo.name}’s card`, detail: `${jo.cardType} · allowed to give ${c.cardType} cards`, onPress: () => go('C11') },
          { title: `${c.name}’s card types`, detail: `Set up by ${jo.givenBy}, ${jo.givenByTitle}`, trusted: true },
        ]} />
        <Box dashed style={{ padding: 10 }}><T s="small">Checked just now. None of these cards has been revoked.</T></Box>
      </Section>
      <Section title="History">
        {history.map((h) => <HistoryItem key={h.date + h.title} {...h} />)}
      </Section>
      <Section title="Card info">
        <Row label="Your name here" value={c.holder} onPress={() => go('C3N')} />
        <Row label="Card type" value={c.cardType} />
        <Row label="Expires" value="No end date" />
      </Section>
      <Button label={`Leave ${c.name}`} kind="secondary" />
    </Screen>
  );
}

// C3N: change the name this card uses.
export function C3Name({ go }: { go: (id: string) => void }) {
  const [name, setName] = useState(c.holder);
  return (
    <Screen header={<Header back="Card info" onBack={() => go('back')} />}>
      <T s="big">Your name at {c.name}</T>
      <NamePicker names={myNames.map((n) => n.name)} value={name} onChange={setName} prompt={`How do you want to be known at ${c.name}?`} />
      <Box dashed style={{ padding: 10 }}><T s="small">People who have your card will see the new name, with “previously {c.holder}” for a while.</T></Box>
      <Button label="Save" onPress={() => go('back')} />
    </Screen>
  );
}
