import React from 'react';
import { Screen, Header, T, Box } from '../kit';

// Screens outside the hero flow, not wireframed yet.
export default function Stub({ go, id, name }: { go: (id: string) => void; id: string; name: string }) {
  return (
    <Screen header={<Header back="Back" onBack={() => go('back')} />}>
      <Box dashed style={{ padding: 20 }}><T center>{id} · {name}</T><T s="small" muted center>Not wireframed yet</T></Box>
    </Screen>
  );
}
