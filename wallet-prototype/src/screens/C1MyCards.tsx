import React, { useState } from 'react';
import { Pressable, View } from 'react-native';
import { Screen, Header, CardStack, T, Button, SearchBar } from '../kit';
import { myCards } from '../data';

// C1: a stack like a phone wallet. Tap any card to open it.
export default function C1MyCards({ go, query: initial = '' }: { go: (id: string) => void; query?: string }) {
  const [q, setQ] = useState(initial);
  const shown = myCards.filter((cd) => `${cd.community} ${cd.type}`.toLowerCase().includes(q.trim().toLowerCase()));
  return (
    <Screen header={<Header title="My Cards" icons onIcon={(w) => go(w === 'messages' ? 'M1' : 'S1')} />}>
      <SearchBar value={q} onChange={setQ} />
      {shown.length ? <CardStack cards={shown} onPress={() => go('C2')} /> : <T muted center>No cards match “{q}”.</T>}
    </Screen>
  );
}

// C0: no cards yet.
export function C0Empty({ go }: { go: (id: string) => void }) {
  return (
    <Screen header={<Header title="My Cards" />}>
      <View style={{ height: 40 }} />
      <T s="title" center>No cards yet</T>
      <T center muted>Cards come from communities you belong to. When someone sends you an invite link, open it here.</T>
      <Button label="Try it out" onPress={() => go('J1')} />
      <Pressable onPress={() => go('S2X')}><T s="small" center style={{ textDecorationLine: 'underline' }}>I already have a wallet</T></Pressable>
    </Screen>
  );
}

// C1 with a search typed in.
export function C1Spread({ go }: { go: (id: string) => void }) { return <C1MyCards go={go} query="farm" />; }
