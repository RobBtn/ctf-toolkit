# Graph Report - ctf-toolkit  (2026-12-13)

## Corpus Check
- 51 files · ~108,485 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 6 file(s) not represented in the graph (top: (none) 3, .css 2, .fish 1)

## Summary
- 1339 nodes · 3084 edges · 73 communities (60 shown, 13 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 63 edges (avg confidence: 0.88)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `ac793b7f`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- re
- app.js
- tool_available
- idor_sweep
- web_attack.py
- resolve_in_challenge
- run_cmd
- calc_helpers.py
- offerQuickCreateTile
- BaseModel
- main.py
- stego_lab.py
- classic_ciphers.py
- send_request
- get
- web_tools.py
- qr_decode.py
- runAutoOne
- crypto_tools.py
- scan
- angecryption.py
- ctf_banner.py
- webprog.py
- rsa_tools.py
- renderPwnRules
- pcap_tools.py
- wpWireNode
- themes.js
- read_remote_file_route
- config.py
- ide.py
- Node
- Utilisation
- binary_tools.py
- _b
- CTF Toolkit
- factor
- challenges.py
- op
- _pack
- _fix_png_dimensions_full
- crypto.py
- _CatcherHandler
- payloads_library
- CyberChef (build local, non versionné)
- calc
- escapeHtml
- process_utils.py
- run.sh
- setup.sh
- start.sh
- pwn_ws
- lcount
- num2words
- nums
- xorstr
- renderFamilyFields
- api.js
- fetch-cyberchef.sh
- stop.sh
- pathlib
- pwn.py
- stego_tools.py
- caido_integration.py
- list_challenges_summary
- updatePwnRuleValues
- renderBlockEditor
- pwnRegTest
- ob-bg.js
- challenges_core.py
- make_client
- crack

## God Nodes (most connected - your core abstractions)
1. `run_cmd()` - 56 edges
2. `challenge_dir()` - 50 edges
3. `tool_available()` - 49 edges
4. `escapeHtml()` - 34 edges
5. `make_client()` - 30 edges
6. `send_request()` - 26 edges
7. `_resolve()` - 25 edges
8. `renderPwnRules()` - 23 edges
9. `CalcError` - 22 edges
10. `renderBlockEditor()` - 18 edges

## Surprising Connections (you probably didn't know these)
- `Utilisation` --references--> `unroman()`  [INFERRED]
  README.md → backend/app/calc_helpers.py
- `Utilisation` --references--> `unmorse()`  [INFERRED]
  README.md → backend/app/calc_helpers.py
- `Utilisation` --references--> `isprime()`  [INFERRED]
  README.md → backend/app/calc_helpers.py
- `Utilisation` --references--> `factor()`  [INFERRED]
  README.md → backend/app/calc_helpers.py
- `Utilisation` --references--> `fib()`  [INFERRED]
  README.md → backend/app/calc_helpers.py

## Import Cycles
- None detected.

## Communities (73 total, 13 thin omitted)

### Community 0 - "re"
Cohesion: 0.17
Nodes (10): _b64d(), CalcError, _div(), evaluate(), ev(), _fact(), _iroot(), _mul() (+2 more)

### Community 1 - "app.js"
Cohesion: 0.02
Nodes (78): ATTACK_FAMILIES, AUDIO_MODE_LABEL, audioChain, audioOrigPlayer, audioResultPlayer, BITS_PRESETS, BLK_CATS, BLK_FUNC_BY (+70 more)

### Community 2 - "tool_available"
Cohesion: 0.07
Nodes (36): run_cmd_full(), tool_available(), binwalk(), carve(), _decode_possible_creds(), entropy(), extract_http_objects(), hexdump() (+28 more)

### Community 3 - "idor_sweep"
Cohesion: 0.40
Nodes (3): idor_sweep_route(), IdorSweepBody, idor_sweep()

### Community 4 - "web_attack.py"
Cohesion: 0.08
Nodes (37): bypass_sweep_route(), BypassSweepBody, catcher_poll(), catcher_stop(), CatcherIdBody, cmdi_auto_detect_route(), cmdi_test(), CmdiAutoDetectBody (+29 more)

### Community 5 - "resolve_in_challenge"
Cohesion: 0.09
Nodes (14): resolve_in_challenge(), BitsBody, carve_offset(), CarveOffsetBody, ColorBody, diff(), DiffBody, extract_appended_route() (+6 more)

### Community 6 - "run_cmd"
Cohesion: 0.13
Nodes (24): challenge_dir(), run_cmd(), analyze_image(), audio_bpm_detect(), audio_channels(), audio_reshape(), binwalk_extract(), bitplanes() (+16 more)

### Community 7 - "calc_helpers.py"
Cohesion: 0.07
Nodes (3): u32(), u64(), _unpack()

### Community 8 - "offerQuickCreateTile"
Cohesion: 0.18
Nodes (11): autoChallName(), baseName(), currentTabCategory(), lastCategory(), obBack(), obCtfNext(), obFileNext(), obGo() (+3 more)

### Community 9 - "BaseModel"
Cohesion: 0.18
Nodes (16): _parse_int(), rsa_batch_gcd(), rsa_common_modulus(), rsa_fermat(), rsa_hastad(), rsa_small_e(), rsa_wiener(), RsaBatchGcdBody (+8 more)

### Community 10 - "main.py"
Cohesion: 0.07
Nodes (15): log_action(), journal_middleware(), no_stale_frontend(), _resolve(), zip_crack(), dns_lookup(), gps(), grep_flags() (+7 more)

### Community 11 - "stego_lab.py"
Cohesion: 0.15
Nodes (8): analyze_image(), add(), describe_bytes(), extract_bits(), _file_key(), _random_map(), _save(), jwt_decode()

### Community 12 - "classic_ciphers.py"
Cohesion: 0.12
Nodes (21): a1z26_decode(), atbash(), _b91_decode(), bacon_decode(), _base_decode_generic(), base_exotic(), _best_shift(), classic_sweep() (+13 more)

### Community 13 - "send_request"
Cohesion: 0.11
Nodes (14): _build_form_data(), _build_xss_chain_payload(), _crawl_and_check(), _fetch_forms(), _finalize_chain_result(), _same_origin_links(), weak_auth_sweep(), _try() (+6 more)

### Community 14 - "get"
Cohesion: 0.08
Nodes (21): get_challenge_detail(), get_current_workspace(), last_used_ctf(), list_categories(), list_challenges(), list_ctfs(), list_recent_downloads(), recent_categories() (+13 more)

### Community 15 - "web_tools.py"
Cohesion: 0.07
Nodes (26): sqli_auto_detect_route(), sqli_blind_extract(), SqliAutoDetectBody, SqliExtractBody, web_proxy(), blind_extract(), ask(), build_payload() (+18 more)

### Community 16 - "qr_decode.py"
Cohesion: 0.08
Nodes (30): _align_positions(), _binarize(), _candidates(), _codewords(), decode_image(), decode_matrix(), _deinterleave(), _div() (+22 more)

### Community 17 - "runAutoOne"
Cohesion: 0.10
Nodes (27): applyLabZoom(), applyStegoType(), autoCardHtml(), combinedFileOptions(), fileUrl(), fillDiffSelects(), fillFileSelect(), fillWordlistSelect() (+19 more)

### Community 18 - "crypto_tools.py"
Cohesion: 0.14
Nodes (9): freq_analysis(), guess_repeating_xor_keylen(), multi_decode_attempts(), record(), _printable_score(), xor_repeating_key(), xor_single_byte_bruteforce(), xor_repeating() (+1 more)

### Community 19 - "scan"
Cohesion: 0.18
Nodes (5): _extract_sink_hints(), _FormParser, recon(), scan(), UrlBody

### Community 20 - "angecryption.py"
Cohesion: 0.13
Nodes (10): craft(), detect_type(), parse_iv(), parse_key(), solve(), _xor(), AngeCraftBody, angecryption_craft() (+2 more)

### Community 21 - "ctf_banner.py"
Cohesion: 0.60
Nodes (3): main(), render(), try_figlet()

### Community 22 - "webprog.py"
Cohesion: 0.12
Nodes (22): Dom, form_target(), _cookies(), _data_uri(), _extract(), _fetch_page(), _find_flag(), flow() (+14 more)

### Community 23 - "rsa_tools.py"
Cohesion: 0.21
Nodes (11): common_modulus_attack(), _continued_fraction(), _convergents(), _crt(), _egcd(), hastad_broadcast(), _integer_nth_root(), _long_to_bytes() (+3 more)

### Community 24 - "renderPwnRules"
Cohesion: 0.16
Nodes (20): activeRule(), blkGenScript(), blkInitSync(), blkParse(), blkParseScript(), blkScriptIsCustom(), blkStripOuter(), blkSyncFromTree() (+12 more)

### Community 25 - "pcap_tools.py"
Cohesion: 0.17
Nodes (16): analyze(), _decode(), _decode_ipv4(), _decode_ipv6(), _decode_l4(), extract_creds(), follow_stream(), _parse_classic() (+8 more)

### Community 26 - "wpWireNode"
Cohesion: 0.09
Nodes (43): setBtnPhase(), wpAddNode(), wpApplyFilter(), wpAutoWire(), wpBuildDoc(), wpCalcRule(), wpCleanNode(), wpCurve() (+35 more)

### Community 27 - "themes.js"
Cohesion: 0.36
Nodes (6): apply(), buildGrid(), closeModal(), markActive(), openModal(), setCurrent()

### Community 28 - "read_remote_file_route"
Cohesion: 0.13
Nodes (8): catcher_start(), _CatcherServer, ssti_probe_stored(), StoredSstiProbeBody, StoredXssProbeBody, xss_probe_stored(), check(), cmdi_auto_detect()

### Community 29 - "config.py"
Cohesion: 0.15
Nodes (13): _detect_downloads_dir(), detect_editor(), detect_image_viewer(), detect_terminal(), find_rockyou(), install_missing(), status(), detect_distro() (+5 more)

### Community 30 - "ide.py"
Cohesion: 0.20
Nodes (10): _cursor_line(), editor_command(), fill_placeholders(), pick_editor(), prepare_project(), run_hint(), _term_wrap(), venv_python() (+2 more)

### Community 31 - "Node"
Cohesion: 0.13
Nodes (4): _Builder, form_fields(), Node, walk()

### Community 32 - "Utilisation"
Cohesion: 0.18
Nodes (10): caesar(), crt(), fib(), join(), md5(), rot13(), unmorse(), unroman() (+2 more)

### Community 33 - "binary_tools.py"
Cohesion: 0.24
Nodes (6): cyclic(), cyclic_find(), de_bruijn(), db(), cyclic(), cyclic_find()

### Community 34 - "_b"
Cohesion: 0.22
Nodes (9): _b(), b32(), b85(), crc32(), sha1(), sha256(), sha512(), texthex() (+1 more)

### Community 35 - "CTF Toolkit"
Cohesion: 0.22
Nodes (8): Architecture, CTF Toolkit, Installation, Lancer l'appli, Licence, Pourquoi, Roadmap, Sécurité / portée

### Community 36 - "factor"
Cohesion: 0.25
Nodes (7): divisors(), factor(), isprime(), nextprime(), phi(), _pollard(), prevprime()

### Community 37 - "challenges.py"
Cohesion: 0.13
Nodes (16): set_current_workspace(), set_flag(), update_notes(), kitty_remote_socket(), launch_detached(), create_challenge(), CurrentWorkspaceBody, FlagBody (+8 more)

### Community 39 - "_pack"
Cohesion: 0.40
Nodes (5): p16(), p32(), p64(), p8(), _pack()

### Community 40 - "_fix_png_dimensions_full"
Cohesion: 0.22
Nodes (4): _ensure_wav_pcm16(), _fix_png_dimensions_full(), crop_bottom_strip(), ocr_preprocess()

### Community 41 - "crypto.py"
Cohesion: 0.16
Nodes (20): a1z26(), atbash(), basex(), classic_sweep(), crack_archive(), decode_attempts(), freq_analysis(), hash_text() (+12 more)

### Community 44 - "CyberChef (build local, non versionné)"
Cohesion: 0.40
Nodes (4): CyberChef (build local, non versionné), Installer, Intégration, Mettre à jour

### Community 46 - "escapeHtml"
Cohesion: 0.14
Nodes (30): angeCall(), audioStepLabel(), enc(), escapeHtml(), highlightVars(), ic(), load(), loadToolsStatus() (+22 more)

### Community 47 - "process_utils.py"
Cohesion: 0.31
Nodes (3): CmdResult, run_cmd_async(), _truncate()

### Community 49 - "run.sh"
Cohesion: 0.50
Nodes (3): CTF_DIR, run.sh script, WORDLISTS

### Community 50 - "setup.sh"
Cohesion: 0.83
Nodes (3): say(), setup.sh script, warn()

### Community 51 - "start.sh"
Cohesion: 0.50
Nodes (3): CTF_DIR, start.sh script, WORDLISTS

### Community 52 - "pwn_ws"
Cohesion: 0.17
Nodes (13): _encode(), _legacy_rules(), pwn_ws(), auto_check(), _do_check(), flag_in(), pump_reader(), send_raw() (+5 more)

### Community 58 - "renderFamilyFields"
Cohesion: 0.29
Nodes (7): buildFamilyField(), refreshAttackFamilyFields(), refreshToolFamilyFields(), renderFamilyFields(), renderTargetBanner(), renderWebCandidates(), selectWebCandidate()

### Community 62 - "pathlib"
Cohesion: 0.28
Nodes (3): main(), _namespace(), run()

### Community 63 - "pwn.py"
Cohesion: 0.13
Nodes (14): format_result(), to_wire(), apply_format(), choose_rule(), extract_vars(), _fmt_int(), formula_answer(), _decode() (+6 more)

### Community 64 - "stego_tools.py"
Cohesion: 0.07
Nodes (19): adjust_and_save(), build_polyglot(), _container_end(), detect_hidden_boundary_data(), extract_appended(), fix_png_dimensions(), generate_bitplanes(), gif_frames() (+11 more)

### Community 65 - "caido_integration.py"
Cohesion: 0.21
Nodes (8): get_caido_address(), get_caido_ca_cert_path(), get_caido_proxy_url(), is_running(), launch(), wait_reachable(), caido_launch(), caido_status()

### Community 67 - "updatePwnRuleValues"
Cohesion: 0.28
Nodes (9): applyPwnFormat(), jsMatches(), pwnEval(), pwnRuleNumber(), pwnRulesPayload(), pwnSource(), renderPwnPreview(), schedulePwnPreview() (+1 more)

### Community 68 - "renderBlockEditor"
Cohesion: 0.21
Nodes (14): blkLabel(), blkLooseNorm(), blkMake(), blkNodeAt(), blkPaletteHTML(), blkPaletteItems(), blkPopOutside(), blkRoot() (+6 more)

### Community 70 - "pwnRegTest"
Cohesion: 0.12
Nodes (18): activate(), close(), endOnboarding(), makeSshTerminal(), append(), send(), makeWavePlayer(), draw() (+10 more)

### Community 71 - "ob-bg.js"
Cohesion: 0.32
Nodes (4): frame(), readTheme(), rgb(), wake()

### Community 72 - "challenges_core.py"
Cohesion: 0.19
Nodes (8): create_challenge(), ensure_solve(), _extract_archive(), find_main_binary(), _notes_header(), render_solve(), _run_recon(), slugify()

### Community 74 - "make_client"
Cohesion: 0.09
Nodes (14): caido_send(), CaidoSendBody, custom_request(), CustomRequestBody, _file_read_variants(), graphql_introspect_route(), GraphqlBody, _looks_like_file() (+6 more)

### Community 77 - "crack"
Cohesion: 0.40
Nodes (3): crack(), CrackBody, _guess_john_format()

## Knowledge Gaps
- **4 isolated node(s):** `CTF_DIR`, `WORDLISTS`, `CTF_DIR`, `WORDLISTS`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 420 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **13 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `run_cmd()` connect `run_cmd` to `tool_available`, `web_attack.py`, `challenges.py`, `challenges_core.py`, `crypto.py`, `main.py`, `_fix_png_dimensions_full`, `crack`, `send_request`, `process_utils.py`, `scan`?**
  _High betweenness centrality (0.045) - this node is a cross-community bridge._
- **What connects `CTF_DIR`, `WORDLISTS`, `CTF_DIR` to the rest of the system?**
  _4 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `app.js` be split into smaller, more focused modules?**
  _Cohesion score 0.023443223443223443 - nodes in this community are weakly interconnected._
- **Why does `tool_available()` connect `tool_available` to `caido_integration.py`, `web_attack.py`, `challenges.py`, `run_cmd`, `challenges_core.py`, `crypto.py`, `main.py`, `_fix_png_dimensions_full`, `crack`, `send_request`, `process_utils.py`, `scan`, `config.py`?**
  _High betweenness centrality (0.035) - this node is a cross-community bridge._
- **Should `tool_available` be split into smaller, more focused modules?**
  _Cohesion score 0.07344632768361582 - nodes in this community are weakly interconnected._
- **Why does `challenge_dir()` connect `run_cmd` to `tool_available`, `web_attack.py`, `challenges.py`, `resolve_in_challenge`, `challenges_core.py`, `_fix_png_dimensions_full`, `main.py`, `make_client`, `get`, `angecryption.py`, `ide.py`, `pwn.py`?**
  _High betweenness centrality (0.013) - this node is a cross-community bridge._
- **Should `web_attack.py` be split into smaller, more focused modules?**
  _Cohesion score 0.07918552036199095 - nodes in this community are weakly interconnected._