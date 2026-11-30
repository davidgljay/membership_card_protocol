import React from 'react';
import { Screen, T, Notice, Button } from '../kit';
import { community as c } from '../data';

export function J3Expired({ go }: { go: (id: string) => void }) {
  return (
    <Screen>
      <Notice icon="clock" title="This invite link has ended">
        <T center muted>{c.granter}’s link for {c.name} stopped working on {c.expires}.</T>
      </Notice>
      <T center>Ask the card granter for a new link.</T>
      <Button label="Close" kind="secondary" onPress={() => go('back')} />
    </Screen>
  );
}

export function J3Full({ go }: { go: (id: string) => void }) {
  return (
    <Screen>
      <Notice icon="users" title="This invite link is full">
        <T center muted>All {c.slots} cards from {c.granter}’s link have been claimed.</T>
      </Notice>
      <T center>Ask the card granter for a new link.</T>
      <Button label="Close" kind="secondary" onPress={() => go('back')} />
    </Screen>
  );
}
