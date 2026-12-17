# MCP tools

The broker has no REST API. The HTTP server on `127.0.0.1:8787` serves only the MCP server at `/mcp` (Streamable HTTP). Each other path gives 404. The server refuses requests from web pages (`Origin` header) and requests with a foreign `Host` header.

Agents use agent-vault only through these tools. The reason: any local program can reach `127.0.0.1`, and one way in keeps one set of rules.

The tools never return a password, a card or an identity value. To use a login, a card or an identity, the agent sends the `tab`, the refs of the fields from its [browse](../README.md#install) snapshot, and the ref of the submit button. The broker fills the values into the page itself, and clicks the button. See [docs/security.md](security.md#how-a-fill-works) for the reason and the checks.

## Add the server to OpenCode

Use a client that runs tools inside scripts. In `~/.config/opencode/opencode.json`:

```json
{
  "mcp": {
    "servers": {
      "vault": { "type": "remote", "url": "http://127.0.0.1:8787/mcp", "oauth": false, "codemode": true }
    }
  }
}
```

The server sends its rules as MCP instructions, and OpenCode adds them to the system prompt. Approvals are for one OpenCode session. A request without an OpenCode session ID has the scope `mcp`, and all such requests share it.

## Results and errors

Each tool waits until the person answers, so the agent needs no retry loop. A tool never throws: a failure is a normal result.

| Field | Meaning |
| --- | --- |
| `ok` | `true` or `false`. |
| `status` | Only if `ok` is `false`: an HTTP-style status. |
| `error` | Only if `ok` is `false`: a text or a fixed code. |
| `hint`, `step`, `field`, `ref` | Only for a fill error. See below. |
| `filled` | In a fill result, the names of the fields that the broker filled. In a fill error, the fields that can keep a value. See below. |
| `name`, `username` | In a fill result, and in a fill error after an approval. `username` is there for a login only. |

| Status | Meaning |
| --- | --- |
| 400 | The request is not valid: a missing parameter, a `tab` or a ref that is not valid, an empty TOTP key, or a kind that this tool cannot fill. |
| 403 | Denied or expired. `status: "used"`: the one-use card approval was already used. After a denial, the same request gets this answer for 2 minutes, with no new prompt; do not ask again unless the user says so. A lock or a revoke clears the denial. Also: the item has "Master password re-prompt" on, or the fill code is `origin_mismatch` or `tab_read_only` (for `origin_mismatch`, see the code table). |
| 404 | No item matches. For cards and identities, `available` lists the item names. Also: the fill code is `ref_not_found` or `tab_not_found`, or the `write_id` is not open for this session. |
| 409 | Several items match: send `user` or `name`. Also: the login exists (`save_new_login`); a change or a TOTP key for the item is open, on any of its saved websites (the result has the `write_id` only for the session that started it); or the vault was locked after the change started (the change is over: do not fill or confirm it). |
| 422 | The fill failed. `error` is one of the fill codes. |
| 429 | Too many fills run now: 4 at a time. Or too many prompts wait for the person: 3 for one session, or 8 in total. Wait for an answer, then call again. |
| 502 | The broker cannot read the item, or the Bitwarden server failed. |
| 503 | The vault is locked (ask the user to run `agent-vault unlock`), no Bitwarden account is set up, no device is paired to approve, or the fill code is `browse_unavailable` or `browse_unsafe`. |

A fill error has `{error, step, hint, field?, ref?, filled?, name?, username?}`. `error` is a fixed code. The broker never forwards text from browse. A failure before the approval has no item name. After an approval it also has `name`, and `username` for a login. `filled` is there when a field can keep a value: when the clear had an error, when the script did not find the mark of a field that it filled, or when the fill of a field failed after the broker found its ref. A ref that does not exist gives `ref_not_found`, and the field is not in `filled`. It lists every planned field when the broker does not know what the script did. The instructions tell the agent not to read these fields, and to tell the person.

| Code | Status | Meaning |
| --- | --- | --- |
| `ref_not_found` | 404 | The ref is not on the page. Take a new snapshot. |
| `ref_stale` | 422 | The page changed after the snapshot, or the field changed its label. Take a new snapshot. |
| `not_a_password_field` | 422 | A password goes only into a visible password input. |
| `not_a_text_field` | 422 | The field cannot hold this value: wrong tag or type. |
| `not_a_button` | 422 | `submit_ref` is not the ref of a button. |
| `field_hidden` | 422 | The field or the button is not visible. |
| `page_not_rendering` | 422 | A field looked hidden, and the tab draws no frames: its window is minimized or hidden. Show the window, or use another browser. |
| `field_disabled` | 422 | The field or the button is disabled, or the field is read-only. |
| `value_too_long` | 422 | The field accepts fewer characters than the value has. |
| `no_matching_option` | 422 | The list has no option for the value. |
| `no_value` | 422 | The vault item has no value for this kind. |
| `origin_mismatch` | 403 | Without `frame`: the top page is not on the site of `url` (for a login: or not on a website saved in the login). If the tab is on another host, send the URL of the page that the tab shows and call again; the person sees that site in the prompt. With `frame`: the field or the button is in that frame, and the rule of the fill does not allow it, or the frame is deeper than 3. Another URL does not help. If it fails again, stop and tell the person. |
| `page_changed` | 422 | The page or the field changed between the check and the fill. |
| `tab_not_found` | 404 | The tab is not a browse tab, or browse does not list it. |
| `tab_read_only` | 403 | The tab is read-only. Use a tab that is not read-only. |
| `submit_failed` | 422 | The click on the button failed. The broker tries to clear the fields. |
| `browse_unavailable` | 503 | The broker cannot use browse, or no browser is connected. |
| `browse_unsafe` | 503 | The self-check found that browse writes script text to disk. The broker does not fill. Tell the person. |
| `fill_failed` | 422 | The fill did not complete, or the value in the field was not the value that the broker set. |

| Step | Meaning |
| --- | --- |
| `start` | The start of browse and the self-check. |
| `check` | The check of the fields and the button. |
| `fill` | The fill script. |
| `verify` | The check of the value in the field. |
| `submit` | The check and the click of the button. |
| `result` | The result of the script. |

The broker checks the fields before it sends the prompt, so a wrong ref, a wrong page, a read-only tab or a missing value gets an error and uses no approval. It does not compare a value with the `maxlength` of its field before the prompt, because the page can read that limit and then learn the length of a secret. `value_too_long` comes after the approval. The values stay in the broker. Only `value_too_long`, `no_matching_option`, `page_changed`, `fill_failed` and `submit_failed` normally come after the approval. A change or a new login has no values in the check, because the password does not exist yet. A fill that fails tries to clear the fields that it filled.

Scrub: before a result goes out, the broker looks for each secret value (a password, a TOTP code, a card number, a card code) and for each part of 8 characters of it, in the raw answer of browse and in the result. If it finds one, the result is only `{error: "fill_failed", step}`. Identity values and the identity username are checked only when they have 8 characters or more. The broker adds the item name after this check, because an identity item can be named after the person.

## Common parameters

| Parameter | Use |
| --- | --- |
| `url` | The page or the site: an `http` or `https` URL, or a host name, which gets `https://`. The person sees its site in the prompt. For `fill_login`, `change_password` and `save_new_login`, send the URL of the page that the tab shows: the top page must be on the origin of this URL. |
| `reason` | A short, true reason. The person reads it on the phone. The broker keeps the first 160 characters. |
| `tab` | The browse tab: the number or the name that browse gave. The tab must not be read-only. |
| `*_ref` | The ref of a field from the browse snapshot, such as `"e7"`. A ref has letters and digits only, at most 16. |
| `submit_ref` | The ref of the button to click after all fields are filled and verified. The page then leaves the filled form at once. Not necessary, but recommended. For a card or an identity, send it only when the person agreed to pay or to send the form. |

## Fill tools

A fill result is `{ok: true, status: "filled", filled, submitted, page, name}`. `filled` lists the kinds that the broker filled. `submitted` is `true` if the broker clicked the button. `page` is the origin of the top page. `name` is the item name.

### fill_login

Fills a login. The approval lasts 15 minutes for the same session, site and login, so call again for the next step of a sign-in with only the field that is visible now.

| Parameter | Use |
| --- | --- |
| `url`, `reason`, `tab` | Required. |
| `user` | The username, when several logins match the site. |
| `username_ref`, `password_ref` | The username and the password input. |
| `totp_ref` | The input for the one-time code. The broker fills the current TOTP code of the login. |
| `submit_ref` | The sign-in or Next button. |

The result also has `username`. The top page must be on the origin of `url`: the same scheme and host, and the same port only when the URL names a port that is not the default. It must also be covered by a website saved in the login, and so must the frame of each field and each frame between it and the top page.

### fill_card

Fills a card. Each approval is for one use, so send all card refs in one call.

| Parameter | Use |
| --- | --- |
| `url`, `reason`, `tab` | Required. `url` is the checkout page. |
| `name` | The item name. Not necessary if the vault has only one card. |
| `cardholder_name_ref`, `number_ref`, `code_ref` | The cardholder name, the card number and the security code. |
| `exp_month_ref`, `exp_year_ref` | The expiry month and year (an input or a list). |
| `exp_ref` | One input for the expiry date, MM/YY. |
| `submit_ref` | The pay button. |

The top page must be on the site of `url` (match type Host). The frame of each field must be the top origin or an `https` origin without a port. Each frame between it and the top page must be the top origin or the field's own origin. The prompt shows each card frame that is not the shop, and the approval is for these frames only. A frame without a known chain of parent origins is refused.

### fill_identity

Fills an identity. The approval lasts 15 minutes for the same session, site and item. The broker never fills and never gives the SSN, the passport number or the license number. An identity has no company field, because the Bitwarden library of the broker (rbw 1.15) has none.

| Parameter | Use |
| --- | --- |
| `url`, `reason`, `tab` | Required. |
| `name` | The item name. Not necessary if the vault has only one identity. |
| `title_ref`, `first_name_ref`, `middle_name_ref`, `last_name_ref` | The title and the names. |
| `full_name_ref` | One input for the whole name: the first, middle and last name, joined with spaces. |
| `email_ref`, `phone_ref`, `username_ref` | The email, the phone number and the username. |
| `address1_ref`, `address2_ref`, `address3_ref`, `city_ref`, `postal_code_ref` | The address. |
| `state_ref`, `country_ref` | An input or a list. The broker matches the value with the value or the text of an option, not case-sensitive. |
| `submit_ref` | The button that sends the form. |

The top page must be on the site of `url` (match type Host). As for a card, the frame of each field must be the top origin or an `https` origin without a port, and each frame between it and the top page must be the top origin or the field's own origin. Payment providers put the billing address in the frame of the card fields (Stripe Checkout, for example). The prompt shows each frame that is not the top page, at most 3 (`Address fields in: js.stripe.com`), and the approval is for these frames only. A phone number is compared by letters and digits.

## Password tools

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as agent-vault
    participant W as browse (own process)
    participant H as Person
    participant S as Website
    participant V as Bitwarden server
    A->>B: change_password {url, reason, tab, refs, submit_ref}
    B->>W: Check the fields and the button (no values)
    B->>H: Approval prompt
    H-->>B: Approve
    B->>W: Fill the old and the new password, click submit
    W->>S: The form has the values, and it is sent
    B-->>A: {write_id, filled, submitted}
    A->>S: Look at the page
    alt The site accepted it
        A->>B: confirm_write {write_id}
        B->>V: Save the item
    else The site refused it
        A->>B: cancel_write {write_id}
    end
```

The broker makes the password. The agent never gets it. An approval is for what its prompt showed and for the values that the change saves. A request with other values gets a prompt of its own.

### change_password

Starts a password change for an existing login.

| Parameter | Use |
| --- | --- |
| `url`, `reason` | Required. `url` is the URL of the page that the tab shows, with the change-password form. |
| `user` | The username, when several logins match. |
| `length` | Password length, 12 to 128. Default: 24. |
| `symbols` | `false` if the site does not accept symbols. Default: `true`. |
| `tab` | The tab with the change-password form. Needed if you send a ref. |
| `username_ref`, `old_password_ref`, `new_password_ref`, `confirm_password_ref`, `submit_ref` | Not necessary. With them, the broker fills the form as soon as the person approves. |

The top page must be on the origin of `url`: the same scheme and host, and the same port only when the URL names a port that is not the default. It must also be covered by a website saved in the login, and so must the frame of each field and each frame between it and the top page, as for `fill_login`.

Only one change or TOTP key is open for an item at a time, on any of its saved websites. A second request gets 409, and the `write_id` is in that result only for the session that started the open change. The prompt says "Also fills the current password." when the login has a password. A lock that comes after the change started ends it: `fill_write` and `confirm_write` get 409, `cancel_write` still works, and the user can read the new password with `agent-vault pending show` after the next unlock, while the vault key stays the same.

The result is `{write_id, name, username, expires_in, next}`. `next` tells the agent what to do next. With a `tab` and refs, the result also has the fill result (`status: "filled"`, `filled`, `submitted`, `page`). If the fill fails, the result is the fill error with the `write_id`, and the change stays open: call `fill_write`.

### save_new_login

Starts saving a new login after a sign-up.

| Parameter | Use |
| --- | --- |
| `url`, `user`, `reason` | Required. `user` is the username or email of the new account. |
| `name` | The item name. Default: the site host. |
| `length`, `symbols` | As for `change_password`. |
| `totp` | A TOTP key to save with the login: an `otpauth://totp/` URL, a `steam://` URL or a base32 key. |
| `tab` | The tab with the sign-up form. Needed if you send a ref. |
| `username_ref`, `password_ref`, `confirm_password_ref`, `submit_ref` | Not necessary. With them, the broker fills the form at once. |

The result is as for `change_password`, and it has `code` (the current code of `totp`) if the request has `totp`. `totp` must not be empty: an empty key gets 400. The result is 409 if the login exists. The top page must be on the origin of `url`: the same scheme and host, and the same port only when the URL names a port that is not the default. The origin of the URL is the only website of the new login, so the frame of each field, and each frame between it and the top page, must be on that origin too.

### fill_write

Fills the passwords of an open change into a form. It needs no new approval. Use it for a form with steps, or when the first fill failed. Only the session that started the change can use it. It uses the websites that the item had when the change started: a sync in between does not widen the fill. After a lock that ended the change, it gets 409.

| Parameter | Use |
| --- | --- |
| `write_id`, `tab` | Required. |
| `username_ref` | The username input. |
| `old_password_ref`, `new_password_ref` | For `change_password`. |
| `password_ref` | For `save_new_login`. |
| `confirm_password_ref`, `submit_ref` | The input that repeats the new password, and the button. |

The result is `{status: "filled", filled, submitted, page, write_id}`, or a fill error. A TOTP write has no fill.

### save_totp

Starts saving a TOTP key to an existing login. The password stays the same.

| Parameter | Use |
| --- | --- |
| `url`, `secret`, `reason` | Required. `secret` is the TOTP key. |
| `user` | The username, when several logins match. |

The result is `{write_id, name, username, code, expires_in, next}`. Give `code` to the site if it asks for one before it turns on two-step login. The key came from the agent, so `code` is not a new secret. `secret` must not be empty: an empty key gets 400. If the login has a key, the prompt has the title "REPLACE" and the fact "Replaces the saved TOTP key.".

### confirm_write

Saves the change to Bitwarden. Call it only after the site accepted the password or the code. Parameter: `write_id`. The result is `{ok: true, saved: true}`. It needs no fill before it. If the save fails, the status is 502 with `saved: false`, and the agent must not try again. If the vault was locked after the change started, the change is over: the status is 409, nothing is saved, and the user can read the new password with `agent-vault pending show`, while the vault key stays the same. While the vault is locked, a confirm saves nothing: the status is 503, and the change stays open for a cancel.

### cancel_write

Does not save the change. Parameter: `write_id`. The result is `{ok: true, saved: false}`. The user can still see the change with `agent-vault pending`.

A change is not lost:

- The broker writes each change to its `pending` directory before it fills the password.
- If the agent cancels, does not confirm within 30 minutes, or the save fails, the file stays. `agent-vault pending` shows it. `agent-vault pending show <id>` shows the password. It needs the master password and an unlocked vault, and it is the only way to see the password of a change. The secrets are encrypted with the vault key: if that key changes (a sync brings a new account encryption key, or a login to another account), `pending show` cannot decrypt an older file, but the list still shows the site, the item and the user name. The old password shows exact: each hidden or control character shows as `\u{XXXX}`. `agent-vault pending clear` also ends the change in memory: a later `fill_write` or `confirm_write` gets 404.
- Before it saves, the broker reads the item from the server again. It refuses the change if the password or the notes changed after the request. For a TOTP key, it also refuses if the saved key changed.
- A change keeps all other parts of the item: notes, fields, passkeys, attachments, and the archive flag.

## Other tools

### one_time_code

Gives the current code for a TOTP key that the agent has. It needs no approval and does not use the vault, so it also works when the vault is locked. Parameter: `secret`.

- For an `otpauth://totp/` URL, a `steam://` URL or a base32 key, the result is `{code, expires_in}`.
- For an `otpauth-migration://` URL (an export from Google Authenticator), the result is `{accounts, skipped}`. Each account has `issuer`, `account`, `secret` (an `otpauth://totp/` URL to send to `save_totp`), `code` and `expires_in`. HOTP accounts are in `skipped`, because Bitwarden cannot use them.
- The status is 400 if the key is empty or not valid. In an `otpauth://` URL, `digits` must be from 1 to 9 and `period` from 1 to 3600 seconds.

### status

Shows the vault state: `{ok, unlocked, state}`. `state` is `logged_out`, `locked` or `unlocked`.

### revoke_approvals

Removes all approvals, so each next request asks the person again. A prompt that is open at the revoke still answers its waiting request once, and leaves no approval for a later request. The result is `{ok: true}`.

## Secrets in results

| Tool | Value in the result |
| --- | --- |
| `fill_login` | The `username` of the login, the item `name` and `page`. |
| `fill_card`, `fill_identity` | The item `name` and `page`. |
| `change_password`, `save_new_login` | `name` and `username`. `code` for a TOTP key that the agent sent. |
| `save_totp` | `code` of the key that the agent sent. |
| `one_time_code` | The code of the key that the agent sent. |
| Other tools | None. |
