import csv, re, sys
# id, cluster-free section, name, story, personas, rung, spec, sources, msgtypes, notes
U = [
# --- Joining
("UC01","Joining","Review an invite","As someone who opened an invite link, I want to see on one screen who is offering the card, what it is, and what it unlocks, so that I can decide in seconds.","P2 P4 P8","Member","§4 open offer receipt","A1","","Shows issuer chain in plain words, slots left, expiry."),
("UC02","Joining","See that an invite couldn't be verified","As a recipient, I want a clear screen when an invite can't be verified, so that I don't fall for a scam.","P2 P4","Member","§4","A2","","Unverified offers are never shown. Copy can say it isn't crypto (no tokens, decided 2026-11-25)."),
("UC03","Joining","Create a wallet and accept a first card in one step","As a first-time recipient, I want setting up my wallet and accepting my first card to feel like one step, so that getting a card isn't a project.","P2 P4 P8","Member","§3, open_offer_acceptance_new_wallet.md","A3 G1","","Passkey framed as \"save to your phone\"; named progress states."),
("UC04","Joining","Accept another card with an existing wallet","As someone who already holds cards, I want to accept a new card without repeating setup, so that joining a second community takes seconds.","P2 P4","Member","open_offer_acceptance_existing_wallet.md","A4","",""),
("UC05","Joining","Accept a card offered to one of my cards","As a cardholder, I want to review a card offered to one of my existing cards and accept it, so that people who know me can add me directly.","P2 P4 P8","Member","§4 existing-recipient flow","A5","card_offer card_offer_accepted","Arrives in the inbox."),
("UC06","Joining","Decline an offer","As a recipient, I want to decline an offer, so that I'm not left with a pending item.","P2 P4","Member","§4","A6","card_offer_declined","Offerer is not notified (decided 2026-11-28); say so."),
("UC07","Joining","Understand an expired or full link","As a recipient whose link expired or filled up, I want a clear reason and a next step, so that I'm not stuck.","P2","Member","E-12, E-13","A7","","Next step: ask the organizer for a new link."),
("UC08","Joining","Preview where I'm being sent","As a recipient who just claimed a card, I want to see where I'm being sent before I'm redirected, so that I'm not phished.","P2 P4","Member","§4 redirect_url","A8","",""),
("UC09","Joining","Turn on notifications","As a new cardholder who has seen what my card unlocks, I want to turn on notifications, so that I hear from my community.","P2","Member","notification_relay.md","P2 attention model","","Ask only after the value is visible."),
# --- Wallet
("UC10","Wallet","Browse my cards","As a member, I want to see all the cards I hold in one wallet, so that I have one home for my communities.","P2 P4 P8","Member","—","B1","","Cards live \"in a wallet\" (decided 2026-11-25)."),
("UC11","Wallet","See what a card unlocks","As a cardholder, I want to see the services and links my card gives me, right after claiming and any time later, so that the card feels useful.","P2 P4 P8","Member","§1 preferred_services","B2 H1 H2","","Links with images (T5); plain links depend on SG-1."),
("UC12","Wallet","View a card's status and history","As a holder, I want to see my card's status and history, so that I know where I stand.","P2 P4","Member","§5 log 1xx–7xx","B3","",""),
("UC13","Wallet","Get told when my card changes","As a holder, I want to be told when someone updates my card, with their message, so that changes don't surprise me.","P2 P4","Member","§5","B4","card_update_notification","History still shows changes when notification is suppressed."),
("UC14","Wallet","Post my side of a note or removal","As a holder who disagrees with an annotation or revocation, I want to post my side, so that others see both.","P4","Member","§5 P2 update dispute","B5","",""),
("UC15","Wallet","Leave a community","As a member leaving, I want to give up my card voluntarily, so that I leave in good standing.","P2 P4","Member","§5 code 801","B6","",""),
("UC16","Wallet","Renew a card before it expires","As a holder, I want an early warning before my card expires and an easy renewal, so that I don't lose access.","P8","Member","valid_until","J4","",""),
# --- Using a card
("UC17","Using a card","Log in to a site with my card","As a member, I want to log in to a site that accepts my card, starting from the site or a shared link, so that I don't need another account.","P2 P4 P8","Member","§8, process_specs/card_login.md","C1 H3 J2","auth_request auth_response auth_confirmation","Hero flow. Show what the card reveals (J2)."),
("UC18","Using a card","Open a site from my card","As a cardholder, I want to open any of my card's recommended sites in one tap, so that the card stays useful.","P2 P4 P8","Member","§8 wallet-initiated login, protocol-objects §18","C2 H2","","Hero flow."),
("UC19","Using a card","Join a members-only room","As a member, I want to join a room my card unlocks, so that I can take part in discussions.","P2 P4 P8","Member","matrix_room_membership.md","C2 J3","",""),
("UC20","Using a card","See who is asking for my card","As a member, I want to know who is asking before I share my card, so that I don't present it to an impostor.","P2 P4 P8","Member","§8","C3","","Requester identity weighs more than its domain."),
("UC21","Using a card","Choose which card to present","As a member with more than one qualifying card, I want to choose which one to present, so that I control what I reveal.","P4 P8","Member","§8 P1 wallet chooser","C4","",""),
("UC22","Using a card","Learn I don't have the right card","As a member without a qualifying card, I want a clear message, so that I know why I can't continue.","P2","Member","§8","C5","error","Show \"You don't have the card required\", not the request (decided 2026-11-28)."),
("UC23","Using a card","Sign or co-sign a statement","As a member, I want to sign a statement with my card, alone or with others, so that it carries my membership's weight.","P3 P4","Member","§6","C6","",""),
("UC24","Using a card","Suggest a resource","As a cardholder, I want to suggest a new resource for my community, so that the card can unlock things members build.","P2 P4","Member","—","H4","","Later (decided 2026-11-25)."),
# --- Messaging
("UC25","Messaging","Read messages from my community","As a member, I want to read messages and see at a glance that they really come from my community, so that I can trust them.","P2 P4 P8","Member","§7","D2","text","Unknown roots are rejected (decided 2026-11-28)."),
("UC26","Messaging","Receive announcements","As a member, I want to receive announcements from my community's organizers, so that I stay informed.","P2 P4","Member","messaging #18","D1","announcement",""),
("UC27","Messaging","Message another cardholder","As a member, I want to message another member through their card, so that we can talk without swapping numbers.","P2 P4 P8","Member","messaging #1","D3","text","Lower priority (T7)."),
("UC28","Messaging","Add a contact","As a member, I want to add a contact by QR code in person or by a link sent another way, so that I can reach them later.","P2 P4","Member","—","D3 T7","","No directory by default (T7)."),
("UC29","Messaging","Introduce two contacts","As a member or organizer, I want to introduce two people I know, so that they can reach each other.","P1 P2 P3 P5","Member","messaging #17","D3 T7","introduction",""),
("UC30","Messaging","Reply, react, edit, retract or forward","As a sender, I want the usual message actions, so that messaging feels normal.","P2 P4","Member","§6, messaging #2–4","D4","reply reaction edit","Edit history visible."),
("UC31","Messaging","Report a harmful message","As a member, I want to report a harmful message, so that the community can act.","P2 P4","Member","messaging #21","D5","flag","Reports aren't anonymous; say so first."),
("UC32","Messaging","Delete messages and manage read receipts","As a member, I want to remove messages and control read receipts, so that I control my metadata.","P4","Member","messaging #19–20","D6","delete read_receipt","Read receipts on for now (decided 2026-11-28)."),
("UC33","Messaging","Understand a message from a later-removed card","As a reader, I want to know whether a message was trustworthy when sent, even if the sender was removed later, so that I can judge it.","P4","Member","§7 historical semantics","D7","",""),
# --- Issuing
("UC34","Inviting and members","Create an invite link","As an organizer, I want to create an invite link with limits, so that people can claim cards without me online.","P1 P3 P5 P7","Issuer","§2 open offer creation","E1","","Unlimited links need explicit acknowledgment."),
("UC35","Inviting and members","Share an invite safely","As an organizer, I want to share a link in a group chat or send a single-use link privately, and be coached on which fits, so that the right people get in.","P1 P3 P5 P7","Issuer","§2 step 3","E1 J1 T9","","Every first card comes by link; this is about training granters (T9)."),
("UC36","Inviting and members","Issue a card after checking credentials","As a professional network organizer, I want to send a single-use link only after checking someone's license, so that the card means \"verified physician\".","P7","Issuer","§2","J1","",""),
("UC37","Inviting and members","Offer a card to an existing cardholder","As an organizer, I want to offer a card to someone who already holds a card, so that only that person can claim it.","P1 P3 P5","Issuer","§2, §4 targeted","E2","card_offer",""),
("UC38","Inviting and members","Watch an invite link","As an organizer, I want to see claims so far and slots left on a link, so that I notice if it leaks.","P1 P3 P5","Issuer","§2","E4","",""),
("UC39","Inviting and members","Disable an invite link","As an organizer, I want to shut a leaked link down early, so that a forwarded link doesn't flood the community.","P1 P3 P5","Issuer","—","E4 T8","","Depends on SG-2."),
("UC40","Inviting and members","See my members","As an organizer, I want to see the cards I've granted, filtered by card type, inviter, link and status, so that I know my membership.","P1 P3 P5 P7","Issuer","protocol-objects §11","E3","","Removed cards stay, greyed out (T6). Design for 15 to 600 members."),
("UC41","Inviting and members","Message one member","As an organizer, I want to message any member I've brought in, so that I can reach them directly.","P1 P3 P5","Issuer","messaging #1","E3a","text",""),
("UC42","Inviting and members","Send an announcement","As an organizer, I want to send an announcement to all my members or a segment, so that everyone hears from me.","P1 P3 P5 P7","Issuer","messaging #18","D1 E3a","announcement","Show the recipient count."),
("UC43","Inviting and members","See who invited whom","As an organizer, I want to see the invite chain for any member, so that I know who vouched for whom.","P3 P1","Issuer","chain walk","E10","",""),
("UC44","Inviting and members","Endorse or note something on a card","As an organizer, I want to endorse, annotate, or flag a concern on a member's card, so that the record reflects reality without removal.","P1 P3","Issuer","§5 2xx 4xx 6xx 7xx","E7","",""),
("UC45","Inviting and members","Update a member's details","As an organizer, I want to update a member's details, such as making them a steward, so that cards stay accurate.","P1 P3","Issuer","§5 1xx–5xx","E8","",""),
("UC46","Inviting and members","Remove a member","As an organizer, I want to remove a member through a short dialogue that fits what happened, so that consequences are fair.","P1 P3 P5 P7","Issuer","§5 8xx 9xx","E5 J5 T10","card_update_notification","Dialogue per T10; lapsed eligibility is quiet (J5)."),
("UC47","Inviting and members","Restore a member removed by mistake","As an organizer, I want to restore someone I removed in error, so that a mistake doesn't follow them.","P1 P3","Issuer","successor card, supersedes","E6","",""),
("UC48","Inviting and members","Help a member regain access","As an organizer, I want to help a member who lost access get their card back, and as that member, to stop it if I didn't ask.","P1 P3 P2","Issuer","key_rotation.md §2.6","G8","",""),
# --- Card types and resources
("UC49","Card types and resources","Get a card type set up","As a new organizer, I want hands-on help setting up my card type, so that I don't have to define rules myself.","P1 P3 P7","Card-type manager","§1","F1 F2 T1 T2","","No builder in v1; the protocol team sets policies up (T1, T2)."),
("UC50","Card types and resources","Let stewards invite or remove people","As an organizer, I want to let trusted members invite and maybe remove people, so that the work is shared.","P1 P3 P5","Card-type manager","requester_predicate, revocation_permissions","E9","","v1 setup via the protocol team (T2)."),
("UC51","Card types and resources","Manage recommended sites and links","As a card type's manager, I want to add, reorder or remove the sites and links holders see, so that the card points to what the community uses.","P1 P3 P7","Card-type manager","§1 preferred_services, code 302","I1 I2 T5","","Plain links depend on SG-1."),
("UC52","Card types and resources","Review suggested resources","As a card type's manager, I want to review resources holders suggest, so that good ideas can become recommended.","P1 P3","Card-type manager","—","I3","","Later (follows UC24)."),
("UC53","Card types and resources","Create a members-only room","As an organizer, I want to create a room that accepts one or more card types, so that the card unlocks something real.","P1 P3 P7","Card-type manager","POST /matrix/rooms","F6","",""),
("UC54","Card types and resources","Limit a room by card details","As an organizer, I want to limit a room to holders with certain details, such as specialty, so that focused discussions stay focused.","P7","Card-type manager","room predicate field match","J3","",""),
("UC55","Card types and resources","Change a card type","As an organizer, I want to change a card type later and understand the effect on existing cards.","P1 P3","Card-type manager","§1, §5","F3","","No policy editing UX in v1 (T2)."),
("UC56","Card types and resources","Let chapters create their own card types","As a network organizer, I want chapters to create card types within limits I set, so that the network stays coherent.","P3","Card-type manager","policy_creation constraints","F4","","No policy editing UX in v1 (T2)."),
("UC57","Card types and resources","Retire a card type","As an organizer, I want to stop new cards being issued under a card type.","P1 P3","Card-type manager","valid_until","F7","",""),
("UC58","Card types and resources","Manage who can update a card type","As an organizer, I want to choose who else can update my card type, so that it never has to change hands.","P1 P3","Card-type manager","—","T6","","Depends on SG-3."),
# --- Security
("UC59","Security and devices","Add a backup key and recovery alerts","As a security-conscious user, I want to add a YubiKey backup and choose where recovery alerts go, so that only I can recover my wallet.","P3 P4","Member","§3, wallet_backup_and_recovery.md","G2","",""),
("UC60","Security and devices","Recover my wallet after losing my phone","As a holder who lost my phone, I want to recover my cards and understand the 72-hour wait, so that I don't think it's broken.","P2 P4","Member","§3","G3","",""),
("UC61","Security and devices","Stop a recovery I didn't start","As a holder, I want to be alerted and able to cancel if someone else starts recovering my wallet, so that a stolen backup can't take over.","P4","Member","§3","G4","",""),
("UC62","Security and devices","Approve a new device or app","As a holder, I want to approve a new device or app before it acts for my card, and see what it may do.","P4 P8","Member","subcards.md","G5","subcard_sibling_added","Sub-cards stay invisible or are \"app cards\" (T4)."),
("UC63","Security and devices","Remove a lost device","As a holder, I want to remove a lost device, so that it can't sign as me.","P4","Member","subcards.md, code 811","G6","subcard_sibling_removed",""),
("UC64","Security and devices","Respond when something's wrong","As a holder who thinks my card is compromised, I want one \"something's wrong\" action that guides me, so that I take the right step.","P4 P3","Member","key_rotation.md (101, 810, 910)","G7","subcard_sibling_rotated",""),
("UC65","Security and devices","Move to another wallet provider","As a holder, I want to move my wallet to another provider, so that I'm not locked in.","P4","Member","card_migration.md","G9","",""),
("UC66","Security and devices","Choose trusted organizations","As a holder, I want to choose which organizations I trust as roots, so that \"verified\" means something to me.","P4","Member","§7","G10","","v1 rejects unknown roots, so no setting yet (decided 2026-11-28)."),
("UC67","Security and devices","Add another backup method","As a holder, I want to be prompted to add another backup, such as a paper passkey, so that I don't lose everything.","P2 P4","Member","§3","T11","","Later, P2 (decided 2026-11-28)."),
]
OUT=[
("Auditor review of issuance records","F5","Governance roles are out of scope (decided 2026-11-25)."),
("API and agent messaging","api.advertise, api.invoke, api.response, mcp.tool_call, mcp.tool_result, mcp.prompt, mcp.resource","Developer and agent persona, later."),
("Notary outputs","notary_output","Infrastructure; may later address linkability (T12)."),
("Press, root and governance administration","","Infrastructure roles (Brief 01 §1)."),
]
stories=open(sys.argv[1]).read()
ids=set(re.findall(r"\*\*([A-J]\d+a?) \[",stories))
covered=set(); 
for u in U:
    for t in u[7].split():
        covered.add(t)
missing=sorted(i for i in ids if i not in covered and i!="F5")
mt=["text","reaction","reply","edit","card_offer","card_offer_accepted","card_offer_declined","card_update_notification","subcard_sibling_added","subcard_sibling_removed","subcard_sibling_rotated","auth_request","auth_response","introduction","announcement","read_receipt","delete","flag","error","auth_confirmation"]
mc=set(t for u in U for t in u[8].split())
mmiss=[m for m in mt if m not in mc]
print("stories found",len(ids),"missing",missing,"msg missing",mmiss, "count",len(U))
if missing or mmiss: sys.exit(1)
with open(sys.argv[2]+".csv","w",newline="") as f:
    w=csv.writer(f); w.writerow(["id","section","name","user_story","personas","rung","spec_refs","source_stories","message_types","decisions_notes","cluster","priority"])
    for u in U: w.writerow(list(u)+["",""])
md=["# Design Brief 02 — Wallet Use Cases","","**Status:** Draft for David's completeness review (D4), 2026-11-28","**Source:** Brief 01 (reviewed), `specs/messaging_protocol.md` summary table, decisions in Brief 01 §4","**Sortable copy:** `02_use_cases.csv` (empty `cluster` and `priority` columns for D5)","","### How to read this","","- One row per task a person can do in the wallet: "+str(len(U))+" use cases, plus an out-of-scope list so nothing is silently dropped.","- **Rung** is provisional (Member, Issuer, Card-type manager) until the role ladder is decided in D6.","- **Sections** are only for reading; they are not clusters. Clustering and priority are David's in D5.","- **Notes** carry decisions already made, so they aren't relitigated.","- Coverage check: every story in Brief 01 (A–J, except F5, out of scope) and every user-facing message type maps to at least one use case. The script that checks this lives with the CSV.",""]
sec=None
for u in U:
    if u[1]!=sec:
        sec=u[1]; md+=["",f"## {sec}","","| ID | Use case | User story | Personas | Rung | Spec | From | Notes |","|---|---|---|---|---|---|---|---|"]
    note=u[9]+((" Messages: `"+"`, `".join(u[8].split())+"`.") if u[8] else "")
    md.append(f"| {u[0]} | {u[2]} | {u[3]} | {u[4]} | {u[5]} | {u[6]} | {u[7]} | {note.strip()} |")
md+=["","## Out of scope (accounted for)","","| Area | Covers | Why |","|---|---|---|"]+[f"| {a} | {b} | {c} |" for a,b,c in OUT]
open(sys.argv[2]+".md","w").write("\n".join(md)+"\n")
