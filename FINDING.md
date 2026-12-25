# Task 3: Threat Hunt in DNS Logs

## Finding: BGM-CTR-02

The Belagavi counter PC `BGM-CTR-02` asked for `cdn-mirror-sync.example` 1,562 times, from 17 November 2026 14:25:07 to 22 November 2026 23:59:12 IST, and every query resolved. The typical gap was 297 seconds (67% of gaps within 10% of that), with activity in 130 separate hours, including overnight. The domain is not in the known-services list or the change log, and the calls continued after the PC was restarted on 20 November. Minutes before the first call, the same PC asked for `ghatpaht-refunds.example` (14:18:52), a misspelled look-alike of our name, and `quickfile-share.example` (14:20:31). No other device asked for any of these three domains. This is consistent with a phishing visit, a file download and then malware calling home, but DNS logs cannot show what was clicked, downloaded or run, or whether it caused the reported slowness. I recommend isolating the PC, preserving it and its logs before any cleanup, and blocking all three domains. I would also ask the user about a refund message or file at about 14:18, reset any passwords used on that PC, and have IT examine it.

## What the log shows (step 2)
Each line records when a device (by IP address) asked for a name, the record type and the result; head office logs in UTC and the depots in IST.

After removing exact duplicates and damaged lines, 120,605 records remain; 25,601 are left after removing known services and internal names.
