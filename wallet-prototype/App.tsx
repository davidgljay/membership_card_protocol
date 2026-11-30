import React, { useState, useEffect } from 'react';
import { View, Pressable, ScrollView } from 'react-native';
import { useFonts, PatrickHand_400Regular } from '@expo-google-fonts/patrick-hand';
import { T } from './src/kit';
import J1InviteReview from './src/screens/J1InviteReview';
import J2CouldNotVerify from './src/screens/J2CouldNotVerify';
import { J3Expired, J3Full } from './src/screens/J3LinkEnded';
import { J4NewWallet, J4Slow, J4Existing } from './src/screens/J4Save';
import J5Unlocked, { J5Empty, J5Notify } from './src/screens/J5Unlocked';
import C12Suggest from './src/screens/C12Suggest';
import { M1Inbox, M2Message, MUUnknown } from './src/screens/MMessages';
import J6Leaving from './src/screens/J6Leaving';
import { L1Login, L2Choose, L3NoCard, L4Back, SiteMock, SiteSignedUp } from './src/screens/LLogin';
import C1MyCards, { C0Empty, C1Spread } from './src/screens/C1MyCards';
import C2CardDetail from './src/screens/C2CardDetail';
import C3InfoHistory, { C3Name } from './src/screens/C3InfoHistory';
import S1Settings from './src/screens/S1Settings';
import { S2Backup, S2Alert, S2Compromised, S2Recover, S3Devices, S4Bug, S5Notifications } from './src/screens/SSettings';
import C11OthersCard from './src/screens/C11OthersCard';
import Stub from './src/screens/Stub';
import SMSInvite from './src/screens/SMSInvite';
import { TEST, FULL, emit } from './src/testmode';

type Go = { go: (id: string) => void };
// A tiny state navigator keeps the prototype simple; the real app would use Expo Router.
const groups: { title: string; screens: Record<string, { name: string; C: React.ComponentType<Go> }> }[] = [
  { title: 'Hero flow: join', screens: {
    SMS: { name: 'Text message from Jo (the user test starts here)', C: SMSInvite },
    J1: { name: 'Invite review', C: J1InviteReview },
    J4: { name: 'Save to your phone (new wallet)', C: J4NewWallet },
    J5: { name: 'You’re in: what this card unlocks', C: J5Unlocked },
    J5N: { name: 'Hear from the community? (notifications)', C: J5Notify },
    J6: { name: 'Leaving for the community’s site', C: J6Leaving },
  } },
  { title: 'Hero flow: log in', screens: {
    L1: { name: 'Log in with your card', C: L1Login },
    L4: { name: 'Logged in, back to the site', C: L4Back },
    SITE: { name: 'Partner site (stand-in)', C: SiteMock },
    SITEOK: { name: 'Partner site: signed up for a shift', C: SiteSignedUp },
  } },
  { title: 'Join: other states', screens: {
    J2: { name: 'Couldn’t verify this invite', C: J2CouldNotVerify },
    J3: { name: 'Invite link has ended', C: J3Expired },
    J3F: { name: 'Invite link is full', C: J3Full },
    J4S: { name: 'Save to your phone, slow connection', C: J4Slow },
    J4E: { name: 'Adding to an existing wallet', C: J4Existing },
    J5E: { name: 'You’re in, but no sites yet', C: J5Empty },
  } },
  { title: 'Log in: other states', screens: {
    L2: { name: 'Choose a card', C: L2Choose },
    L3: { name: 'You don’t have the card required', C: L3NoCard },
  } },
  { title: 'Wallet', screens: {
    C0: { name: 'No cards yet', C: C0Empty },
    C1: { name: 'My Cards', C: C1MyCards },
    C1S: { name: 'My Cards, searching “farm”', C: C1Spread },
    C2: { name: 'Card detail', C: C2CardDetail },
    C3: { name: 'Card info and history', C: C3InfoHistory },
    C3N: { name: 'Your name on this card', C: C3Name },
    C11: { name: 'Someone else’s card', C: C11OthersCard },
    C12: { name: 'Suggest a site', C: C12Suggest },
  } },
  { title: 'Messages', screens: {
    M1: { name: 'Messages', C: M1Inbox },
    M2: { name: 'A message', C: M2Message },
    MU: { name: 'From cards you don’t know', C: MUUnknown },
  } },
  { title: 'Settings', screens: {
    S1: { name: 'Settings (your names)', C: S1Settings },
    S2: { name: 'Backup and recovery', C: S2Backup },
    S2A: { name: 'Backup and recovery: someone is recovering your wallet', C: S2Alert },
    S2C: { name: 'My card may be compromised', C: S2Compromised },
    S2X: { name: 'Get your cards back (new phone)', C: S2Recover },
    S3: { name: 'Devices and apps', C: S3Devices },
    S4: { name: 'Report a bug', C: S4Bug },
    S5: { name: 'Notifications', C: S5Notifications },
  } },
];
const all = Object.assign({}, ...groups.map((g) => g.screens)) as Record<string, { name: string; C: React.ComponentType<Go> }>;
const stubs: Record<string, string> = { M4: 'Contacts' };

export default function App() {
  const [fontsLoaded] = useFonts({ PatrickHand_400Regular });
  const fromHash = typeof window !== 'undefined' && window.location?.hash ? window.location.hash.slice(1) : 'index';
  // In test mode the index is hidden and the test always starts on the text message.
  const initial = TEST ? 'SMS' : fromHash;
  const [stack, setStack] = useState<string[]>([initial]);
  const id = stack[stack.length - 1];
  const go = (next: string) => {
    const home = TEST ? 'SMS' : 'index';
    const ns = next === 'back' ? (stack.length > 1 ? stack.slice(0, -1) : [home]) : [...stack, next === 'index' && TEST ? home : next];
    setStack(ns);
    if (typeof window !== 'undefined' && !TEST) window.location.hash = ns[ns.length - 1];
  };
  useEffect(() => { emit('screen', { id }); }, [id]);
  if (!fontsLoaded) return null;
  const s = all[id];
  return (
    <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center', padding: FULL ? 0 : TEST ? 8 : 24, backgroundColor: TEST ? '#fff' : '#fafafa' }}>
      {s ? <s.C key={stack.length + id} go={go} /> : stubs[id] ? <Stub go={go} id={id} name={stubs[id]} /> : (
        <ScrollView contentContainerStyle={{ gap: 6, padding: 24 }}>
          <T s="big">Wallet prototype</T>
          <T s="small" muted>Start the hero flow at J1. Every screen is also reachable here by its ID.</T>
          {groups.map((g) => (
            <View key={g.title} style={{ gap: 4, marginTop: 10 }}>
              <T s="small" muted>{g.title.toUpperCase()}</T>
              {Object.entries(g.screens).map(([k, v]) => (
                <Pressable key={k} onPress={() => go(k)}><T>{k} · {v.name}</T></Pressable>
              ))}
            </View>
          ))}
        </ScrollView>
      )}
    </View>
  );
}
