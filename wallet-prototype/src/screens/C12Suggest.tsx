import React, { useState } from 'react';
import { View } from 'react-native';
import { Screen, Header, T, Box, Button, Field, Notice } from '../kit';
import { community as c, jo } from '../data';

// C12: suggest a site for a community. The suggestion goes as a message to whoever manages the card type.
export default function C12Suggest({ go }: { go: (id: string) => void }) {
  const [sent, setSent] = useState(false);
  if (sent) return (
    <Screen header={<Header back="Back" onBack={() => go('back')} />}>
      <Notice icon="send" title="Suggestion sent">
        <T center muted>{jo.givenBy}, who manages {c.name}’s cards, will decide whether to add it.</T>
      </Notice>
      <Button label="Done" kind="secondary" onPress={() => go('back')} />
    </Screen>
  );
  return (
    <Screen header={<Header back="Back" onBack={() => go('back')} />}>
      <T s="big">Add a resource</T>
      <T muted>Know a site {c.name} could use with this card? Share it, or build one. {jo.givenBy} decides what gets added.</T>
      <Box style={{ padding: 14, gap: 10 }}>
        <T s="title">Share a link</T>
        <Field label="Web address" placeholder="https://" />
        <Field label="Why it’s useful (optional)" placeholder="e.g. we could sign up for tool loans here" />
        <Button label="Send suggestion" onPress={() => setSent(true)} />
      </Box>
      <Box style={{ padding: 14, gap: 10 }}>
        <T s="title">Build one</T>
        <T s="small" muted>Describe what you want and a builder helps you make it, set up so people log in with their {c.name} card.</T>
        <Button label="Open builder" kind="secondary" />
      </Box>
      <T s="small" muted>Suggestions go to {jo.givenBy}, who manages {c.name}’s cards.</T>
    </Screen>
  );
}
