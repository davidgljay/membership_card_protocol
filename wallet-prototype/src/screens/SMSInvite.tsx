import React from 'react';
import { View, Pressable } from 'react-native';
import { Feather } from '@expo/vector-icons';
import { Screen, T } from '../kit';
import { ink, pencil, wash } from '../theme';
import { community as c } from '../data';

// SMS: the phone's own Messages app (not the wallet). Jo's text carries the invite link; tapping it opens J1.
// This is where the user test starts.
export const inviteUrl = 'offers.membershipcard.io/maplestreet/invite-2xt6y';

function Bubble({ children, me }: { children: React.ReactNode; me?: boolean }) {
  return (
    <View style={{ alignSelf: me ? 'flex-end' : 'flex-start', maxWidth: '82%', backgroundColor: me ? '#fff' : wash,
      borderWidth: 1.5, borderColor: me ? ink : wash, borderRadius: 18, paddingVertical: 10, paddingHorizontal: 14 }}>
      {children}
    </View>
  );
}

export default function SMSInvite({ go }: { go: (id: string) => void }) {
  const header = (
    <View style={{ paddingTop: 40, paddingBottom: 10, alignItems: 'center', borderBottomWidth: 1.5, borderColor: ink, gap: 4 }}>
      <View style={{ position: 'absolute', left: 16, top: 44 }}><Feather name="chevron-left" size={24} color={pencil} /></View>
      <View style={{ width: 44, height: 44, borderRadius: 22, backgroundColor: wash, alignItems: 'center', justifyContent: 'center' }}>
        <T>JA</T>
      </View>
      <T s="small">{c.granter}</T>
    </View>
  );
  return (
    <Screen header={header}>
      <T s="small" muted center>Text Message · Today 4:12 PM</T>
      <Bubble><T>Great seeing you at the farm today! 🌱</T></Bubble>
      <Bubble>
        <T>Here’s the membership card I mentioned. Tap to accept it, then you can sign up for a volunteer shift:</T>
        <Pressable onPress={() => go('J1')} style={{ marginTop: 6 }}>
          <T style={{ textDecorationLine: 'underline' }}>{inviteUrl}</T>
        </Pressable>
      </Bubble>
      <T s="small" muted style={{ marginTop: 6 }}>Messages · not part of the wallet</T>
    </Screen>
  );
}
