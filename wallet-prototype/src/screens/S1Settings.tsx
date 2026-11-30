import React from 'react';
import { View, Pressable } from 'react-native';
import { Screen, Header, T, Section, Row, Box } from '../kit';
import { myNames } from '../data';

// S1: settings. Your names are kept here; each card uses one of them.
export default function S1Settings({ go }: { go: (id: string) => void }) {
  return (
    <Screen header={<Header back="My Cards" onBack={() => go('back')} />}>
      <T s="big">Settings</T>
      <Section title="Your names">
        {myNames.map((n) => (
          <Box key={n.name} style={{ padding: 12, gap: 2 }}>
            <T>{n.name}</T>
            <T s="small" muted>{n.usedAt.length ? `Used at ${n.usedAt.join(', ')}` : 'Not used on a card yet'}</T>
          </Box>
        ))}
        <Pressable><T s="small" style={{ textDecorationLine: 'underline' }}>+ Add a name</T></Pressable>
        <T s="small" muted>Names are yours to choose. Each community only sees the name you use with its card.</T>
      </Section>
      <Section title="Wallet">
        <Row label="Notifications" onPress={() => go('S5')} />
        <Row label="Backup and recovery" onPress={() => go('S2')} />
        <Row label="Devices and apps" onPress={() => go('S3')} />
        <Row label="Report a bug" onPress={() => go('S4')} />
      </Section>
    </Screen>
  );
}
