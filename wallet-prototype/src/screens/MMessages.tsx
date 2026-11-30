import React, { useState } from 'react';
import { View, Pressable } from 'react-native';
import { Feather } from '@expo/vector-icons';
import { Screen, Header, T, Section, Cluster, MessageRow, Box, Button, Verified, Notice, SenderCard } from '../kit';
import { announcements, clusters, unknownCount, unknownMessages } from '../data';
import { ink } from '../theme';

// M1: announcements first, then one group per card, then a single line for unknown senders.
export function M1Inbox({ go }: { go: (id: string) => void }) {
  return (
    <Screen header={<Header back="My Cards" onBack={() => go('back')} />}>
      <View style={{ flexDirection: 'row', alignItems: 'center' }}>
        <T s="big" style={{ flex: 1 }}>Messages</T>
        <Pressable onPress={() => go('M4')} accessibilityLabel="Contacts" style={{ padding: 6 }}><Feather name="users" size={22} color={ink} /></Pressable>
      </View>
      <Section title="Announcements">
        <View style={{ borderWidth: 1.5, borderColor: ink, borderRadius: 10, overflow: 'hidden' }}>
          {announcements.map((m) => <MessageRow key={m.id} {...m} onSender={() => go('C11')} onOpen={() => go('M2')} />)}
        </View>
      </Section>
      <Section title="By card">
        {clusters.map((cl, i) => (
          <Cluster key={cl.community} title={cl.community} subtitle={`Your ${cl.type} card${cl.messages.some((m) => m.unread) ? ` · ${cl.messages.filter((m) => m.unread).length} new` : ''}`} count={cl.messages.length} startOpen={i === 0}>
            {cl.messages.map((m) => <MessageRow key={m.id} {...m} onSender={() => go('C11')} onOpen={() => go('M2')} />)}
          </Cluster>
        ))}
      </Section>
      <Pressable onPress={() => go('MU')}>
        <T s="small" muted style={{ textDecorationLine: 'underline' }}>{unknownCount} messages from cards you don’t know</T>
      </Pressable>
    </Screen>
  );
}

// M2: one message. The sender's card is on top and opens their card.
export function M2Message({ go }: { go: (id: string) => void }) {
  const m = clusters[0].messages[0];
  return (
    <Screen header={<Header back="Messages" onBack={() => go('back')} />}>
      <Pressable onPress={() => go('C11')}>
        <Box style={{ padding: 12, gap: 4, backgroundColor: '#f2f2f2' }}>
          <T s="title">{m.from}</T>
          <Verified text={`${m.title}, ${m.community}`} />
        </Box>
      </Pressable>
      <T s="small" muted>To your {m.community} {clusters[0].type} card · {m.when}</T>
      <T>{m.text}</T>
      <Box style={{ padding: 12 }}><T muted>Reply…</T></Box>
      <View style={{ flexDirection: 'row', gap: 16 }}>
        <T s="small" style={{ textDecorationLine: 'underline' }}>React</T>
        <T s="small" style={{ textDecorationLine: 'underline' }}>Forward</T>
        <T s="small" style={{ textDecorationLine: 'underline' }}>Report</T>
      </View>
    </Screen>
  );
}

// MU: messages from verified cards you share no community with.
// Collapsed: one line each (small logo, organization and title, first line of the message). Tap to expand.
function UnknownRow({ m, go }: { m: typeof unknownMessages[number]; go: (id: string) => void }) {
  const [open, setOpen] = useState(false);
  if (!open) return (
    <Pressable onPress={() => setOpen(true)} style={{ flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 10, borderBottomWidth: 1, borderColor: '#b9b9b9' }}>
      <View style={{ width: 26, height: 26, borderRadius: 13, borderWidth: 1.5, borderColor: ink }} />
      <View style={{ flex: 1 }}>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 4 }}>
          <T s="small" numberOfLines={1} style={{ flexShrink: 1 }}>{m.org} – {m.title}</T>
          <Feather name="check-circle" size={12} color={ink} />
        </View>
        <T s="small" muted numberOfLines={1} style={{ fontSize: 13 }}>via {m.path.join(' › ')}</T>
        <T s="small" numberOfLines={1}>{m.text}</T>
      </View>
      <T s="small" muted>{m.when}</T>
    </Pressable>
  );
  return (
    <View style={{ gap: 8, paddingVertical: 10, borderBottomWidth: 1, borderColor: '#b9b9b9' }}>
      <SenderCard org={m.org} title={m.title} name={m.name} path={m.path} onPress={() => go('C11')} />
      <Pressable onPress={() => go('M2')}><T>{m.text}</T><T s="small" muted>{m.when}</T></Pressable>
      <View style={{ flexDirection: 'row', gap: 18 }}>
        <T s="small" style={{ textDecorationLine: 'underline' }}>Reply</T>
        <T s="small" style={{ textDecorationLine: 'underline' }}>Ignore</T>
        <T s="small" style={{ textDecorationLine: 'underline' }}>Report</T>
        <View style={{ flex: 1 }} />
        <Pressable onPress={() => setOpen(false)}><T s="small" muted style={{ textDecorationLine: 'underline' }}>Collapse</T></Pressable>
      </View>
    </View>
  );
}

export function MUUnknown({ go }: { go: (id: string) => void }) {
  return (
    <Screen header={<Header back="Messages" onBack={() => go('back')} />}>
      <T s="big">From cards you don’t know</T>
      <T muted>These cards are verified, but you don’t share a community with them. Check who they are before you reply.</T>
      <View>{unknownMessages.map((m) => <UnknownRow key={m.id} m={m} go={go} />)}</View>
    </Screen>
  );
}
