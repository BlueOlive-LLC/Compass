package com.compass.gateway;

import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import org.slf4j.Logger;

import com.helger.dbnalliance.commons.EDBNAllianceStage;
import com.helger.dbnalliance.commons.security.DBNAllianceTrustStores;
import com.helger.phase4.crypto.AS4CryptoFactoryConfiguration;
import com.helger.phase4.dbnalliance.server.APConfig;
import com.helger.phase4.logging.Phase4LoggerFactory;
import com.helger.security.certificate.TrustedCAChecker;
import com.helger.security.keystore.ITrustStoreDescriptor;
import com.helger.security.keystore.LoadedKeyStore;

/**
 * The DBNAlliance CA certificates the gateway trusts, chosen by {@code dbnalliance.stage}.
 * <ul>
 * <li>{@code pilot} and {@code test}: the Pilot trust store shipped with phase4 (unchanged behaviour).</li>
 * <li>{@code prod}: phase4 ships no production trust store, so the one configured in
 * {@code org.apache.wss4j.crypto.merlin.truststore.*} is used. It must hold the DBNAlliance production root
 * and intermediate CA certificates. The gateway refuses to start if it is missing, empty, or still the Pilot
 * one.</li>
 * </ul>
 * Used for three checks: the gateway's own AP certificate at startup and the sender's certificate on
 * receipt (the phase4 startup code, patched by {@code patch-listener.sh}), and the receiver's SMP and
 * certificate when sending ({@link CompassSendServlet}).
 */
public final class CompassTrust
{
  private static final Logger LOGGER = Phase4LoggerFactory.getLogger (CompassTrust.class);

  private static KeyStore s_aTrustStore;
  private static TrustedCAChecker s_aCAChecker;

  private CompassTrust ()
  {}

  /** @return The trust store for the SMP client. */
  public static synchronized KeyStore smpTrustStore ()
  {
    _init ();
    return s_aTrustStore;
  }

  /** @return The checker for DBNAlliance AP certificates. */
  public static synchronized TrustedCAChecker apCAChecker ()
  {
    _init ();
    return s_aCAChecker;
  }

  private static void _init ()
  {
    if (s_aCAChecker != null)
      return;

    final EDBNAllianceStage eStage = APConfig.getStage ();
    if (eStage != EDBNAllianceStage.PRODUCTION)
    {
      s_aTrustStore = DBNAllianceTrustStores.Config2023.TRUSTSTORE_PILOT;
      s_aCAChecker = DBNAllianceTrustStores.Config2023.PILOT_CA;
      LOGGER.info ("Compass trust: stage " + eStage + ", using the DBNAlliance Pilot CA");
      return;
    }

    final ITrustStoreDescriptor aDescriptor = AS4CryptoFactoryConfiguration.getDefaultInstance ()
                                                                           .getTrustStoreDescriptor ();
    if (aDescriptor == null)
      throw new IllegalStateException ("dbnalliance.stage=prod needs the DBNAlliance production trust store in " +
                                       "org.apache.wss4j.crypto.merlin.truststore.*");
    final LoadedKeyStore aLoaded = aDescriptor.loadTrustStore ();
    if (!aLoaded.isSuccess () || aLoaded.getKeyStore () == null)
      throw new IllegalStateException ("Failed to load the production trust store: " +
                                       aLoaded.getErrorText (Locale.ROOT));
    final KeyStore aKS = aLoaded.getKeyStore ();

    final List <X509Certificate> aCACerts = new ArrayList <> ();
    try
    {
      for (final String sAlias : Collections.list (aKS.aliases ()))
      {
        if (!aKS.isCertificateEntry (sAlias))
          continue;
        final Certificate aCert = aKS.getCertificate (sAlias);
        if (aCert instanceof final X509Certificate aX509)
        {
          aCACerts.add (aX509);
          LOGGER.info ("Compass trust: production CA '" + sAlias + "' = " + aX509.getSubjectX500Principal ());
        }
      }
    }
    catch (final GeneralSecurityException ex)
    {
      throw new IllegalStateException ("Failed to read the production trust store", ex);
    }

    if (aCACerts.isEmpty ())
      throw new IllegalStateException ("The production trust store contains no CA certificates");
    if (aCACerts.contains (DBNAllianceTrustStores.Config2023.CERTIFICATE_PILOT_ROOT) ||
        aCACerts.contains (DBNAllianceTrustStores.Config2023.CERTIFICATE_PILOT_INTERMEDIATE))
      throw new IllegalStateException ("dbnalliance.stage=prod but the configured trust store is the Pilot one. " +
                                       "Point org.apache.wss4j.crypto.merlin.truststore.file to the production trust store.");

    s_aTrustStore = aKS;
    s_aCAChecker = TrustedCAChecker.builder ().trustedCACertificates (aCACerts.toArray (new X509Certificate [0])).build ();
    LOGGER.info ("Compass trust: stage " + eStage + ", using " + aCACerts.size () + " production CA certificate(s)");
  }
}
