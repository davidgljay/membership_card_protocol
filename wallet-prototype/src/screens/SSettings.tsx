import React, { useState } from 'react';
import { View, Pressable, Switch } from 'react-native';
import { Feather } from '@expo/vector-icons';
import { Screen, Header, T, Section, Row, Box, Button, Notice, Input } from '../kit';
import { ink } from '../theme';
import { myCards } from '../data';

const back = (go: (id: string) => void) => <Header back="Settings" onBack={() => go('back')} />;

function Toggle({ label, detail, on: start = true }: { label: string; detail?: string; on?: boolean }) {
  const [on, setOn] = useState(start);
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 10, borderBottomWidth: 1, borderColor: '#b9b9b9' }}>
      <View style={{ flex: 1 }}><T>{label}</T>{detail ? <T s="small" muted>{detail}</T> : null}</View>
      <Switch value={on} onValueChange={setOn} trackColor={{ true: ink, false: "#ccc" }} thumbColor="#fff" {...({ activeThumbColor: "#fff", activeTrackColor: ink } as any)} />
    </View>
  );
}

// S5: notifications, per card.
export function S5Notifications({ go }: { go: (id: string) => void }) {
  return (
    <Screen header={back(go)}>
      <T s="big">Notifications</T>
      <Section title="Tell me about">
        <Toggle label="Announcements" detail="From the people who run your communities" />
        <Toggle label="Messages" detail="From people you know through your cards" />
        <Toggle label="Messages from cards you don’t know" on={false} />
        <Toggle label="Changes to my cards" detail="Endorsements, notes, and expiry reminders" />
      </Section>
      <Section title="By card">
        {myCards.map((cd) => <Toggle key={cd.community + cd.type} label={`${cd.community} · ${cd.type}`} />)}
      </Section>
    </Screen>
  );
}

// S2: backup and recovery, on a phone that has a wallet.
export function S2Backup({ go, alert }: { go: (id: string) => void; alert?: boolean }) {
  return (
    <Screen header={back(go)}>
      <T s="big">Backup and recovery</T>
      {alert && (
        <Box style={{ padding: 14, gap: 8, borderWidth: 3 }}>
          <View style={{ flexDirection: 'row', gap: 8, alignItems: 'center' }}><Feather name="alert-triangle" size={20} color={ink} /><T s="title">Someone is recovering your wallet</T></View>
          <T s="small">A recovery was started from a new device on Nov 28 at 9:40 pm. If it wasn’t you, cancel it. Otherwise it finishes in 2 days, 3 hours.</T>
          <Button label="This wasn’t me, cancel it" />
          <Button label="It was me" kind="quiet" />
        </Box>
      )}
      <Box style={{ padding: 14, gap: 6 }}>
        <View style={{ flexDirection: 'row', gap: 8, alignItems: 'center' }}><Feather name="check-circle" size={20} color={ink} /><T>Your wallet is backed up</T></View>
        <T s="small" muted>Your passkey is saved with your phone’s backup, so a new phone signed in to the same account can get your cards back.</T>
      </Box>
      <Section title="Extra backups">
        <Box dashed style={{ padding: 12, gap: 6 }}>
          <T>Add a second way back in</T>
          <T s="small" muted>If you lose your phone and its backup, there’s no other way to recover your cards. A second backup protects you.</T>
        </Box>
        <Row label="Security key" value="Not added" onPress={() => {}} />
        <Row label="Paper backup" value="Not added" onPress={() => {}} />
      </Section>
      <Section title="Recovery alerts">
        <T s="small" muted>If anyone starts recovering your wallet, we’ll tell you here and you’ll have 72 hours to stop it.</T>
        <Row label="Email" value="l•••@gmail.com" onPress={() => {}} />
        <Row label="Text message" value="Add" onPress={() => {}} />
        <Row label="Trusted contact" value="Add" onPress={() => {}} />
      </Section>
      <Section title="Something wrong?">
        <Row label="My card may be compromised" onPress={() => go('S2C')} />
      </Section>
    </Screen>
  );
}
export function S2Alert({ go }: { go: (id: string) => void }) { return <S2Backup go={go} alert />; }

// S2C: guided response when someone thinks their card is compromised.
export function S2Compromised({ go }: { go: (id: string) => void }) {
  const [pick, setPick] = useState<number | null>(null);
  const options = [
    { t: 'I lost a phone or computer', d: 'Remove that device so it can’t use your cards.', go: 'S3' },
    { t: 'Someone may have used my card', d: 'Replace your card’s key. Your card stays the same, and old messages stay trusted.' },
    { t: 'My whole wallet may be in someone else’s hands', d: 'Stop all your cards now. Your communities will be told it’s for your safety, not because of anything you did.' },
  ];
  return (
    <Screen header={<Header back="Backup and recovery" onBack={() => go('back')} />}>
      <T s="big">My card may be compromised</T>
      <T muted>What happened? We’ll walk you through the right step.</T>
      {options.map((o, i) => (
        <Pressable key={o.t} onPress={() => setPick(i)}>
          <Box style={{ padding: 12, gap: 4, borderWidth: pick === i ? 3 : 1.5 }}>
            <T>{o.t}</T><T s="small" muted>{o.d}</T>
          </Box>
        </Pressable>
      ))}
      <Button label="Continue" onPress={() => pick === 0 ? go('S3') : undefined} />
    </Screen>
  );
}

// S2X: "I already have a wallet" on a new phone with no wallet yet.
export function S2Recover({ go }: { go: (id: string) => void }) {
  const [started, setStarted] = useState(false);
  if (started) return (
    <Screen header={<Header back="Back" onBack={() => setStarted(false)} />}>
      <Notice icon="clock" title="Recovery started">
        <T center muted>For your safety, your cards come back in 72 hours. We’ve told your other devices and your recovery email, so you can stop it if this wasn’t you.</T>
      </Notice>
      <Box style={{ padding: 12 }}><T s="small">Ready on Dec 2 at 3:05 pm. You can close the app; we’ll notify you.</T></Box>
    </Screen>
  );
  return (
    <Screen header={<Header back="Back" onBack={() => go('back')} />}>
      <T s="big">Get your cards back</T>
      <T muted>Choose how you backed up your wallet.</T>
      <Pressable onPress={() => go('C1')}><Box style={{ padding: 12, gap: 4 }}><T>Use my passkey</T><T s="small" muted>If this phone uses the same account as your old one, your cards come back right away.</T></Box></Pressable>
      <Pressable onPress={() => go('C1')}><Box style={{ padding: 12, gap: 4 }}><T>Use my security key or paper backup</T><T s="small" muted>Hold your key to the phone, or scan your paper backup.</T></Box></Pressable>
      <Pressable onPress={() => setStarted(true)}><Box dashed style={{ padding: 12, gap: 4 }}><T>I don’t have any of these</T><T s="small" muted>Start a recovery with your wallet provider. It takes 72 hours, so a thief can’t rush it.</T></Box></Pressable>
    </Screen>
  );
}

// S3: devices and apps that can use your cards.
export function S3Devices({ go }: { go: (id: string) => void }) {
  const [pending, setPending] = useState(true);
  const Item = ({ icon, name, detail, here }: { icon: React.ComponentProps<typeof Feather>['name']; name: string; detail: string; here?: boolean }) => (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 10, borderBottomWidth: 1, borderColor: '#b9b9b9' }}>
      <Feather name={icon} size={20} color={ink} />
      <View style={{ flex: 1 }}><T>{name}</T><T s="small" muted>{detail}</T></View>
      {here ? <T s="small" muted>This device</T> : <T s="small" style={{ textDecorationLine: 'underline' }}>Remove</T>}
    </View>
  );
  return (
    <Screen header={back(go)}>
      <T s="big">Devices and apps</T>
      {pending && (
        <Box style={{ padding: 14, gap: 8, borderWidth: 3 }}>
          <T s="title">A new device wants to use your cards</T>
          <T s="small">iPad · Safari, near Oakland, just now. It will be able to log in and send messages with your cards.</T>
          <View style={{ flexDirection: 'row', gap: 10 }}>
            <View style={{ flex: 1 }}><Button label="Approve" onPress={() => setPending(false)} /></View>
            <View style={{ flex: 1 }}><Button label="Deny" kind="secondary" onPress={() => setPending(false)} /></View>
          </View>
        </Box>
      )}
      <Section title="Devices">
        <Item icon="smartphone" name="iPhone" detail="Added Nov 30" here />
        <Item icon="monitor" name="MacBook · Chrome" detail="Last used Nov 28" />
      </Section>
      <Section title="Apps">
        <Item icon="grid" name="Volunteer shifts" detail="Can log in with your Maple Street Farm card" />
      </Section>
    </Screen>
  );
}

// S4: report a bug.
export function S4Bug({ go }: { go: (id: string) => void }) {
  const [text, setText] = useState('');
  const [sent, setSent] = useState(false);
  if (sent) return (
    <Screen header={back(go)}>
      <Notice icon="check-circle" title="Thanks, we got it"><T center muted>We read every report. We may reply in Messages if we need more detail.</T></Notice>
      <Button label="Done" kind="secondary" onPress={() => go('back')} />
    </Screen>
  );
  return (
    <Screen header={back(go)}>
      <T s="big">Report a bug</T>
      <T muted>What went wrong? What were you trying to do?</T>
      <Input value={text} onChange={setText} placeholder="Describe what happened" />
      <Toggle label="Include a screenshot of the last screen" />
      <Toggle label="Include technical details" detail="App version and device type. No card contents." />
      <Button label="Send report" onPress={() => setSent(true)} />
    </Screen>
  );
}
