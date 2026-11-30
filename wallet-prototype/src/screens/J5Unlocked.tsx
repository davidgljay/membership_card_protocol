import React from 'react';
import { View, Pressable } from 'react-native';
import { Screen, T, PhysicalCard, Section, AppGrid, Box, Button, Notice } from '../kit';
import { community as c } from '../data';

// J5: the payoff right after claiming. "Continue" leads to the notification ask, one step at a time.
export default function J5Unlocked({ go, empty }: { go: (id: string) => void; empty?: boolean }) {
  return (
    <Screen>
      <View style={{ height: 20 }} />
      <T s="big">You’re in</T>
      <PhysicalCard community={c.name} type={c.cardType} holder={c.holder} granter={`From ${c.granter}`} onGranter={() => go('C11')} />
      <Section title="What this card unlocks">
        {empty
          ? <Box dashed style={{ padding: 14 }}><T s="small">Nothing to open yet. {c.name} hasn’t added any sites. When they do, they’ll show up here.</T></Box>
          : <AppGrid items={[...c.sites.map((s) => ({ name: s.name, onPress: () => go('L1') })), ...c.links.map((l) => ({ name: l.name }))]} onAdd={() => go('C12')} />}
      </Section>
      <Button label="Continue" onPress={() => go('J5N')} />
    </Screen>
  );
}

export function J5Empty({ go }: { go: (id: string) => void }) { return <J5Unlocked go={go} empty />; }

// J5N: the notification ask, on its own, right after Continue.
export function J5Notify({ go }: { go: (id: string) => void }) {
  return (
    <Screen>
      <View style={{ height: 40 }} />
      <Notice icon="bell" title={`Hear from ${c.name}?`}>
        <T center muted>Get a notification when they send you an announcement or a message.</T>
      </Notice>
      <Button label="Turn on notifications" onPress={() => go('J6')} />
      <Button label="Not now" kind="quiet" onPress={() => go('J6')} />
    </Screen>
  );
}
