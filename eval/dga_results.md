# Random-looking names (DGA): results

Produced by `python scripts/train_dga_model.py`. Data:
[DGA_domains_dataset](https://github.com/chrmor/DGA_domains_dataset) (Cucchiarelli et al.,
2021): names from 25 malware families and legitimate names from Alexa. The model learns only
from 257,543 legitimate names; it never sees a malware name before this test.

| | One name alone | The rule (5 odd names in 10 minutes) |
| --- | --- | --- |
| Malware detected (average of 25 families) | 58% | 77% |
| False alarms (64,306 legitimate names not used to learn) | 0.8% | 0.1% |
| Families detected at least 95% of the time | 4 of 25 | 19 of 25 |

The rule column is a simulation (1,000 runs per row): an infected device asks for 50 names
of its family, a healthy one for 100 legitimate names.

| Family | One name alone | The rule |
| --- | --- | --- |
| conficker | 29% | 100% |
| corebot | 100% | 100% |
| cryptolocker | 91% | 100% |
| dircrypt | 93% | 100% |
| emotet | 94% | 100% |
| fobber | 88% | 100% |
| gozi | 0% | 0% |
| kraken | 37% | 100% |
| matsnu | 0% | 0% |
| murofet | 98% | 100% |
| necurs | 85% | 100% |
| nymaim | 1% | 0% |
| padcrypt | 70% | 100% |
| pushdo | 19% | 97% |
| pykspa | 53% | 100% |
| qadars | 99% | 100% |
| ramdo | 84% | 100% |
| ramnit | 90% | 100% |
| ranbyus | 94% | 100% |
| rovnix | 100% | 100% |
| simda | 3% | 2% |
| suppobox | 0% | 0% |
| symmi | 26% | 100% |
| tinba | 92% | 100% |
| vawtrak | 7% | 30% |
