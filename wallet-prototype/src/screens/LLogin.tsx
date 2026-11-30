import React, { useEffect, useState } from 'react';
import { View, Pressable } from 'react-native';
import { Screen, T, Notice, Button, Box, Verified, Section, MiniCard, FaceIdSheet, NamePicker } from '../kit';
import { community as c, site, otherCard, myNames } from '../data';
import { TEST, emit, session } from '../testmode';

// L1: who is asking (the organization first, the web address small), what they'll see, which card.
export function L1Login({ go }: { go: (id: string) => void }) {
  const [confirm, setConfirm] = useState(false);
  const [name, setName] = useState(c.holder);
  const [picking, setPicking] = useState(false);
  return (
    <Screen overlay={confirm ? <FaceIdSheet title="Sign in with your passkey?" account="Lena Ortiz" signIn onDone={() => { session.loggedIn = true; go('L4'); }} onCancel={() => setConfirm(false)} /> : null}>
      <View style={{ height: 20 }} />
      <T s="big">Log in with your card</T>
      <Box style={{ padding: 14, gap: 6 }}>
        <T s="title">{site.name}</T>
        <Verified text={`Run by ${site.owner}`} />
        <T s="small" muted>{site.domain}</T>
      </Box>
      <Section title="They’ll see">
        {site.shares.map((x) => <T key={x}>• {x}</T>)}
        {site.asksForName && (picking
          ? <NamePicker names={myNames.map((n) => n.name)} value={name} onChange={(v) => { setName(v); if (myNames.some((n) => n.name === v)) setPicking(false); }} prompt={`Your name for ${site.name}`} note="Only this site sees it." />
          : <View style={{ flexDirection: 'row', gap: 10, alignItems: 'center' }}>
              <T>• Your name: {name}</T>
              <Pressable onPress={() => setPicking(true)}><T s="small" style={{ textDecorationLine: 'underline' }}>Choose another</T></Pressable>
            </View>)}
      </Section>
      <Section title="Using">
        <MiniCard community={c.name} type={c.cardType} />
        <Pressable onPress={() => go('L2')}><T s="small" style={{ textDecorationLine: 'underline' }}>Use a different card</T></Pressable>
      </Section>
      <Button label="Log in" onPress={() => setConfirm(true)} />
      <Button label="Not now" kind="quiet" onPress={() => go('back')} />
    </Screen>
  );
}

// L2: more than one card qualifies.
export function L2Choose({ go }: { go: (id: string) => void }) {
  const [pick, setPick] = useState(0);
  const [always, setAlways] = useState(false);
  const cards = [{ community: c.name, type: c.cardType }, otherCard];
  return (
    <Screen>
      <View style={{ height: 20 }} />
      <T s="big">Choose a card</T>
      <T muted>{site.name} accepts any {site.owner} card. Each card shows different details.</T>
      {cards.map((k, i) => <MiniCard key={k.type} community={k.community} type={k.type} selected={pick === i} onPress={() => setPick(i)} />)}
      <Pressable onPress={() => setAlways(!always)} style={{ flexDirection: 'row', gap: 8, alignItems: 'center' }}>
        <T>{always ? '☑' : '☐'}</T><T>Always use this card for {site.name}</T>
      </Pressable>
      <Button label="Use this card" onPress={() => go('back')} />
    </Screen>
  );
}

// L3: no card that the site accepts.
export function L3NoCard({ go }: { go: (id: string) => void }) {
  return (
    <Screen>
      <Notice icon="credit-card" title="You don’t have the card required">
        <T center muted>{site.name} needs a {site.owner} card. There isn’t one in your wallet.</T>
      </Notice>
      <T center>If you belong to {site.owner}, ask a card granter there for an invite.</T>
      <Button label="Close" kind="secondary" onPress={() => go('back')} />
    </Screen>
  );
}

// L4: logged in, then back to the site.
export function L4Back({ go }: { go: (id: string) => void }) {
  useEffect(() => { const t = setTimeout(() => go('SITE'), 1400); return () => clearTimeout(t); }, []);
  return (
    <Screen>
      <Notice icon="check-circle" title={`You’re logged in to ${site.name}`}>
        <T center muted>Opening it in a new tab…</T>
      </Notice>
    </Screen>
  );
}

// A lo-fi stand-in for the partner site after login (not part of the wallet). It opens in a new browser tab;
// the tab bar lets people switch back to the wallet to keep exploring.
function BrowserTabs({ go }: { go: (id: string) => void }) {
  const tab = (label: string, active: boolean, onPress?: () => void) => (
    <Pressable onPress={onPress} style={{ flex: 1, paddingVertical: 8, paddingHorizontal: 10, borderWidth: 1.5, borderColor: '#222', borderBottomWidth: active ? 0 : 1.5,
      borderTopLeftRadius: 10, borderTopRightRadius: 10, backgroundColor: active ? '#fff' : '#f2f2f2' }}>
      <T s="small" numberOfLines={1} muted={!active}>{label}</T>
    </Pressable>
  );
  return (
    <View style={{ paddingTop: 34, paddingHorizontal: 10 }}>
      <View style={{ flexDirection: 'row', gap: 4 }}>
        {tab('Card wallet', false, () => go('C2'))}
        {tab(site.name, true)}
      </View>
      <View style={{ borderTopWidth: 0, borderBottomWidth: 1.5, borderColor: '#222', paddingVertical: 6 }}>
        <T s="small" muted center>{site.domain}</T>
      </View>
    </View>
  );
}

const shifts = ['Sat · Harvest, 9–12', 'Sun · Compost, 10–12', 'Wed · Seedlings, 4–6'];

// The stand-in site. Before login it asks for a card (this is how "a site that asks" opens L1);
// after login it lists shifts with Sign up buttons.
export function SiteMock({ go }: { go: (id: string) => void }) {
  if (!session.loggedIn) {
    return (
      <Screen header={<BrowserTabs go={go} />}>
        <T s="big">Volunteer shifts</T>
        <T muted>{site.owner} members can sign up for shifts here.</T>
        <Box style={{ padding: 16, gap: 12 }}>
          <T>Log in to see open shifts</T>
          <Button label={`Log in with your ${site.owner} card`} onPress={() => go('L1')} />
        </Box>
        <T s="small" muted center>Partner site, not the wallet</T>
      </Screen>
    );
  }
  return (
    <Screen header={<BrowserTabs go={go} />}>
      <T s="big">Welcome, Lena</T>
      <T muted>Upcoming shifts at {site.owner}</T>
      {shifts.map((x) => (
        <Box key={x} style={{ padding: 12, flexDirection: 'row', alignItems: 'center', gap: 10 }}>
          <T style={{ flex: 1 }}>{x}</T>
          <Pressable onPress={() => go('SITEOK')} style={{ borderWidth: 1.5, borderColor: '#222', borderRadius: 8, paddingVertical: 6, paddingHorizontal: 12 }}>
            <T s="small">Sign up</T>
          </Pressable>
        </Box>
      ))}
      <T s="small" muted center>Partner site, not the wallet</T>
    </Screen>
  );
}

// After signing up for a shift. In test mode this is the task's success moment.
export function SiteSignedUp({ go }: { go: (id: string) => void }) {
  useEffect(() => { emit('task', { id: 'shift-signup' }); }, []);
  return (
    <Screen header={<BrowserTabs go={go} />}>
      <Notice icon="check-circle" title="You’re signed up!">
        <T center muted>See you Saturday at the harvest, Lena.</T>
      </Notice>
      {TEST ? (
        <Box style={{ padding: 14, gap: 6 }}>
          <T s="title">You finished the task</T>
          <T>If you’d like to explore more, tap the Card wallet tab at the top to go back to the app.</T>
          <T>Press Done when you’re finished.</T>
        </Box>
      ) : <Button label="Back to shifts" kind="secondary" onPress={() => go('back')} />}
      <T s="small" muted center>Partner site, not the wallet</T>
    </Screen>
  );
}
