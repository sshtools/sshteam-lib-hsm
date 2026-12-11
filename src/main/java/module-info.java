module com.sshteam.lib.hsm {
	requires transitive com.sshteam.lib;
	requires com.fasterxml.jackson.annotation;
	requires com.jadaptive.hsm;
	requires tools.jackson.databind;
	requires com.sshtools.synergy.client;
	exports com.sshteam.lib.hsm;
}
