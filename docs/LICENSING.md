# Open-source distribution

SentinelAI uses the [Apache License 2.0](../LICENSE). Installation and use require no activation, subscription, renewal server or pilot key. The pilot channel identifies a release track.

## Upgrading an earlier build

- Deploy matching versions of Core, Desktop and Setup. The `/api/admin/license` routes have been removed. Core ignores old licensing settings and leaves legacy database rows intact. Existing audit entries remain readable.
- Retire old renewal credentials and remove obsolete issuer configuration. Before upgrading, review [cloud AI settings](AI.md). A configured gateway can now serve authorized requests without a lease. Leave it unconfigured to keep AI off. Provider usage can incur charges.
- Keep package signing, catalog trust, TLS certificates and enrollment credentials in place. These authenticate software and devices. See [Setup](SETUP.md) and [updates](UPDATES.md).
