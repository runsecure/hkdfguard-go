// Package pipelineagent encrypts a pipeline's secrets under a data encryption key (DEK) that never
// enters this process. It drives hkdfguard-pipeline, the native library's pipeline tool: Start has the
// tool generate the DEK in an agent process of its own, in locked memory; Encrypt sends it one value
// at a time; and ExportSealed has it seal the DEK, signed, to each host pinned when it started, and
// end. An Agent is a hkdfguard.PipelineValueEncryptor, so every pipeline secret writer takes one:
//
//	agent, err := pipelineagent.Start(ctx, pipelineagent.Options{
//		ServiceName: "com.company.orders",
//		HostsFile:   "deploy/hosts.toml",
//		KeyVersion:  3,
//		Algorithm:   hkdfguard.AES256GCM,
//	})
//	if err != nil { ... }
//	defer agent.Close() // ends the agent, wiping the DEK, unless ExportSealed already has
//	writer, err := awssecretsmanager.New(client, agent, []string{"prod/orders#db-password"}, awssecretsmanager.Options{})
//	if err != nil { ... }
//	defer writer.Close()
//	if err := writer.PullSecrets(ctx); err != nil { ... }
//	if err := writer.WriteJSONSecrets("out/secrets.json"); err != nil { ... }
//	release, err := agent.ExportSealed(ctx, "out/release", pipelineagent.SealOptions{
//		ExpiresIn: 15 * time.Minute, SigningKeyFile: "signer.key"})
//	// Deliver secrets.json, and each release.Hosts[i].EnvelopeFile to its host, for
//	// hkdfguard wrap --dek-envelope-file.
//
// Write the encrypted secrets before exporting: the agent ends with its one export, so nothing can be
// encrypted under that DEK afterwards.
//
// # Requirements
//
// The tool runs on Linux only; elsewhere Start fails with hkdfguard.ErrUnsupported, and
// cryptoprovider/managed's PipelineDataProtector is what to use. The agent needs 4 MiB of lockable
// memory (ulimit -l), and a folder for its socket that only this user or root can change, all the way
// up: $XDG_RUNTIME_DIR, or Options.AgentFolder. Nothing beneath /tmp will do, so neither will
// os.MkdirTemp's default.
//
// # What is exposed
//
// A value goes to the tool on its standard input, never as an argument, and the tool is given none of
// this process's environment but PATH, HOME, LANG and TZ, so no cloud, vault or CI credential reaches
// it. A secret's name - the identifier its value is bound to - is an argument, which every account on
// the machine may be able to read while the call runs, and the release's manifest.json lists every
// name. Don't put anything secret in a name.
//
// While the agent runs, any process of the same user can use it: to encrypt a value, to end it, or to
// export it, though only to the hosts pinned at Start. None can read its DEK.
//
// If this process ends without Close or ExportSealed, the agent stays until Options.Lifetime runs out
// or the CI runner ends the job's processes, and then wipes the DEK.
//
// It is a module of its own (github.com/runsecure/hkdfguard-go/cryptoprovider/pipelineagent).
package pipelineagent
