/* USER CODE BEGIN Header */
/**
  ******************************************************************************
  * File Name          : Target/lwipopts.h
  * Description        : This file overrides LwIP stack default configuration
  *                      done in opt.h file.
  ******************************************************************************
  * @attention
  *
  * Copyright (c) 2026 STMicroelectronics.
  * All rights reserved.
  *
  * This software is licensed under terms that can be found in the LICENSE file
  * in the root directory of this software component.
  * If no LICENSE file comes with this software, it is provided AS-IS.
  *
  ******************************************************************************
  */
/* USER CODE END Header */

/* Define to prevent recursive inclusion --------------------------------------*/
#ifndef __LWIPOPTS__H__
#define __LWIPOPTS__H__

#include "main.h"

/*-----------------------------------------------------------------------------*/
/* Current version of LwIP supported by CubeMx: 2.1.2 -*/
/*-----------------------------------------------------------------------------*/

/* Within 'USER CODE' section, code will be kept by default at each generation */
/* USER CODE BEGIN 0 */

/* USER CODE END 0 */

#ifdef __cplusplus
 extern "C" {
#endif

/* STM32CubeMX Specific Parameters (not defined in opt.h) ---------------------*/
/* Parameters set in STM32CubeMX LwIP Configuration GUI -*/
/*----- WITH_RTOS disabled (Since FREERTOS is not set) -----*/
#define WITH_RTOS 0
/*----- CHECKSUM_BY_HARDWARE enabled -----*/
#define CHECKSUM_BY_HARDWARE 1
/*-----------------------------------------------------------------------------*/

/* LwIP Stack Parameters (modified compared to initialization value in opt.h) -*/
/* Parameters set in STM32CubeMX LwIP Configuration GUI -*/
/*----- Default value in ETH configuration GUI in CubeMx: 1524 -----*/
#define ETH_RX_BUFFER_SIZE 1536
/*----- Value in opt.h for NO_SYS: 0 -----*/
#define NO_SYS 1
/*----- Value in opt.h for SYS_LIGHTWEIGHT_PROT: 1 -----*/
#define SYS_LIGHTWEIGHT_PROT 0
/*----- Value in opt.h for MEM_ALIGNMENT: 1 -----*/
#define MEM_ALIGNMENT 4
/*----- Default Value for H7 devices: 0x30004000 -----*/
/* Moved down to 0x30002000 to give the LwIP heap 24 KB instead of 16 KB.
 * Legal because ETH_RX_BUFFER_CNT has been reduced from 8 to 5 in
 * ethernetif.c, so the RX pool (5*1536=7680 B starting at 0x30000100)
 * ends at 0x30001F00 and does not overlap this pointer.               */
#define LWIP_RAM_HEAP_POINTER (0x30004000) /* default_buffers_01: from ST FW_H7 V1.12.1 NUCLEO-H723ZG LwIP_TCP_Echo_Server lwipopts.h */
/*----- Value supported for H7 devices: 1 -----*/
#define LWIP_SUPPORT_CUSTOM_PBUF 1
/*----- Value in opt.h for LWIP_ETHERNET: LWIP_ARP || PPPOE_SUPPORT -*/
#define LWIP_ETHERNET 1
/*----- Value in opt.h for LWIP_DNS_SECURE: (LWIP_DNS_SECURE_RAND_XID | LWIP_DNS_SECURE_NO_MULTIPLE_OUTSTANDING | LWIP_DNS_SECURE_RAND_SRC_PORT) -*/
#define LWIP_DNS_SECURE 7
/*----- Value in opt.h for TCP_SND_QUEUELEN: (4*TCP_SND_BUF + (TCP_MSS - 1))/TCP_MSS -----*/
/* Raised from 32 to 64 because TCP_SND_BUF is now 16*MSS = 23360 B.   */
/* default_buffers_01: TCP_SND_QUEUELEN removed, lwIP opt.h / CubeMX default applies */
/*----- Value in opt.h for TCP_SNDLOWAT: LWIP_MIN(LWIP_MAX(((TCP_SND_BUF)/2), (2 * TCP_MSS) + 1), (TCP_SND_BUF) - 1) -*/
/* default_buffers_01: TCP_SNDLOWAT removed, lwIP opt.h / CubeMX default applies */
/*----- Value in opt.h for TCP_SNDQUEUELOWAT: LWIP_MAX(TCP_SND_QUEUELEN)/2, 5) -*/
/* default_buffers_01: TCP_SNDQUEUELOWAT removed, lwIP opt.h / CubeMX default applies */
/*----- Value in opt.h for TCP_WND_UPDATE_THRESHOLD: LWIP_MIN(TCP_WND/4, TCP_MSS*4) -----*/
/* default_buffers_01: TCP_WND_UPDATE_THRESHOLD removed, lwIP opt.h / CubeMX default applies */
/*----- Value in opt.h for LWIP_NETIF_LINK_CALLBACK: 0 -----*/
#define LWIP_NETIF_LINK_CALLBACK 1
/*----- Value in opt.h for LWIP_NETCONN: 1 -----*/
#define LWIP_NETCONN 0
/*----- Value in opt.h for LWIP_SOCKET: 1 -----*/
#define LWIP_SOCKET 0
/*----- Value in opt.h for RECV_BUFSIZE_DEFAULT: INT_MAX -----*/
#define RECV_BUFSIZE_DEFAULT 2000000000
/*----- Value in opt.h for LWIP_STATS: 1 -----*/
#define LWIP_STATS 0
/*----- Value in opt.h for CHECKSUM_GEN_IP: 1 -----*/
#define CHECKSUM_GEN_IP 0
/*----- Value in opt.h for CHECKSUM_GEN_UDP: 1 -----*/
#define CHECKSUM_GEN_UDP 0
/*----- Value in opt.h for CHECKSUM_GEN_TCP: 1 -----*/
#define CHECKSUM_GEN_TCP 0
/*----- Value in opt.h for CHECKSUM_GEN_ICMP6: 1 -----*/
#define CHECKSUM_GEN_ICMP6 0
/*----- Value in opt.h for CHECKSUM_CHECK_IP: 1 -----*/
#define CHECKSUM_CHECK_IP 0
/*----- Value in opt.h for CHECKSUM_CHECK_UDP: 1 -----*/
#define CHECKSUM_CHECK_UDP 0
/*----- Value in opt.h for CHECKSUM_CHECK_TCP: 1 -----*/
#define CHECKSUM_CHECK_TCP 0
/*----- Value in opt.h for CHECKSUM_CHECK_ICMP6: 1 -----*/
#define CHECKSUM_CHECK_ICMP6 0
/*-----------------------------------------------------------------------------*/
/* USER CODE BEGIN 1 */

/* Increase TCP buffers for large TLS 1.3 + X9.146 handshake flights.
 * ML-DSA-44  server flight ~  8 KB  -> fits 16 KB heap
 * ML-DSA-65  server flight ~ 15 KB  -> fits 16 KB heap (tight)
 * ML-DSA-87  server flight ~ 22 KB  -> needs >=24 KB heap + ~24 KB SND_BUF
 * So we now run on a 24 KB heap (heap pointer moved to 0x30002000,
 * RX pool shrunk to 5 buffers). SND_BUF must be >= largest single
 * TLS record the stack can push (Certificate at L5 = 17.3 KB).         */
#define TCP_MSS (1500 - 40) /* default_buffers_01: from ST FW_H7 V1.12.1 NUCLEO-H723ZG LwIP_TCP_Echo_Server lwipopts.h */
#define TCP_WND (4*TCP_MSS) /* default_buffers_01: from ST FW_H7 V1.12.1 NUCLEO-H723ZG LwIP_TCP_Echo_Server lwipopts.h */
#define TCP_SND_BUF (4*TCP_MSS) /* default_buffers_01: from ST FW_H7 V1.12.1 NUCLEO-H723ZG LwIP_TCP_Echo_Server lwipopts.h */
#define MEMP_NUM_TCP_SEG TCP_SND_QUEUELEN /* default_buffers_01: from ST FW_H7 V1.12.1 NUCLEO-H723ZG LwIP_TCP_Echo_Server lwipopts.h */
#define TCP_TTL 255 /* default_buffers_01: from ST FW_H7 V1.12.1 NUCLEO-H723ZG LwIP_TCP_Echo_Server lwipopts.h */
#define MEMP_NUM_TCP_PCB 10 /* default_buffers_01: from ST FW_H7 V1.12.1 NUCLEO-H723ZG LwIP_TCP_Echo_Server lwipopts.h */
#define MEM_SIZE (14*1024) /* default_buffers_01: from ST FW_H7 V1.12.1 NUCLEO-H723ZG LwIP_TCP_Echo_Server lwipopts.h */

/* USER CODE END 1 */

#ifdef __cplusplus
}
#endif
#endif /*__LWIPOPTS__H__ */
